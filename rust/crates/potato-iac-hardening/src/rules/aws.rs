//! AWS infrastructure hardening checks (21 non-IAM rules: NET, S3, DB, ENC, EC2, EKS, LAMBDA, ECR, LOG, KMS).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::eval::{EvalValue, TriState, eval_to_json, flatten_value, unresolved_reason};
use crate::rules::{
    CheckFilter, FindingDraft, IngressCheck, LinkedResources, ProtoKind, RuleContext,
    SetAsideEntry, as_i64, check_open_ingress, classify_protocol, find_linked, is_false,
    is_not_true, is_one_of, is_public_cidr, is_true, parse_json_doc, register_coverage,
};
use crate::tf_model::{BodyView, EvalState, TfModel};

static RE_OLD_TLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)ELBSecurityPolicy-(2015|2016-08|TLS-1-0|TLS-1-1|FS-2018-06)|TLS-1-0|TLS-1-1|ELBSecurityPolicy-2016",
    )
    .expect("valid regex")
});
static RE_PRIVILEGED_JSON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""privileged"\s*:\s*(true|__IAC)"#).expect("valid regex"));
static RE_S3_PUBLIC_URI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"AllUsers|AuthenticatedUsers").expect("valid regex"));

struct AwsRuleGroup {
    checks: &'static [&'static str],
    types: &'static [&'static str],
    run: fn(&mut RuleContext<'_>, usize),
}

const AWS_RULES: &[AwsRuleGroup] = &[
    AwsRuleGroup {
        checks: &["AWS-NET-01", "AWS-NET-02"],
        types: &["aws_security_group", "aws_default_security_group"],
        run: check_security_group,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-01", "AWS-NET-02"],
        types: &["aws_security_group_rule"],
        run: check_sg_rule,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-01", "AWS-NET-02"],
        types: &["aws_vpc_security_group_ingress_rule"],
        run: check_vpc_sg_ingress_rule,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-01"],
        types: &["aws_eks_node_group"],
        run: check_eks_node_group,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-03"],
        types: &["aws_network_acl", "aws_default_network_acl"],
        run: check_nacl,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-03"],
        types: &["aws_network_acl_rule"],
        run: check_nacl_rule,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-04"],
        types: &[
            "aws_instance",
            "aws_launch_configuration",
            "aws_subnet",
            "aws_launch_template",
            "aws_ecs_service",
        ],
        run: check_public_ip,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-05"],
        types: &["aws_default_security_group", "aws_vpc"],
        run: check_default_sg,
    },
    AwsRuleGroup {
        checks: &["AWS-NET-06"],
        types: &["aws_vpc"],
        run: check_vpc_flow_logs,
    },
    AwsRuleGroup {
        checks: &["AWS-S3-01"],
        types: &["aws_s3_bucket", "aws_s3_bucket_acl"],
        run: check_s3_acl,
    },
    AwsRuleGroup {
        checks: &["AWS-S3-02"],
        types: &["aws_s3_bucket", "aws_s3_bucket_public_access_block"],
        run: check_s3_pab,
    },
    AwsRuleGroup {
        checks: &["AWS-S3-03"],
        types: &["aws_s3_bucket"],
        run: check_s3_hygiene,
    },
    AwsRuleGroup {
        checks: &["AWS-DB-01"],
        types: &[
            "aws_db_instance",
            "aws_rds_cluster_instance",
            "aws_dms_replication_instance",
            "aws_neptune_cluster_instance",
            "aws_mq_broker",
            "aws_redshift_cluster",
        ],
        run: check_db_public,
    },
    AwsRuleGroup {
        checks: &["AWS-DB-01"],
        types: &["aws_elasticsearch_domain", "aws_opensearch_domain"],
        run: check_search_public,
    },
    AwsRuleGroup {
        checks: &["AWS-DB-01"],
        types: &[
            "aws_db_snapshot",
            "aws_db_cluster_snapshot",
            "aws_mwaa_environment",
        ],
        run: check_snapshot_and_mwaa,
    },
    AwsRuleGroup {
        checks: &["AWS-ENC-01"],
        types: &[
            "aws_ebs_volume",
            "aws_instance",
            "aws_launch_configuration",
            "aws_launch_template",
            "aws_db_instance",
            "aws_rds_cluster",
            "aws_redshift_cluster",
            "aws_efs_file_system",
            "aws_neptune_cluster",
            "aws_docdb_cluster",
            "aws_elasticache_replication_group",
            "aws_elasticsearch_domain",
            "aws_opensearch_domain",
            "aws_sqs_queue",
            "aws_sns_topic",
            "aws_kinesis_stream",
        ],
        run: check_enc_at_rest,
    },
    AwsRuleGroup {
        checks: &["AWS-ENC-02"],
        types: &[
            "aws_lb_listener",
            "aws_alb_listener",
            "aws_cloudfront_distribution",
            "aws_elasticsearch_domain",
            "aws_opensearch_domain",
            "aws_elasticache_replication_group",
        ],
        run: check_enc_in_transit,
    },
    AwsRuleGroup {
        checks: &["AWS-EC2-01"],
        types: &[
            "aws_instance",
            "aws_launch_template",
            "aws_launch_configuration",
        ],
        run: check_imds,
    },
    AwsRuleGroup {
        checks: &["AWS-EC2-02"],
        types: &[
            "aws_ecs_task_definition",
            "aws_batch_job_definition",
            "aws_codebuild_project",
        ],
        run: check_privileged_container,
    },
    AwsRuleGroup {
        checks: &["AWS-EKS-01", "AWS-EKS-02"],
        types: &["aws_eks_cluster"],
        run: check_eks_cluster,
    },
    AwsRuleGroup {
        checks: &["AWS-LAMBDA-01"],
        types: &[
            "aws_lambda_function_url",
            "aws_api_gateway_method",
            "aws_apigatewayv2_route",
        ],
        run: check_lambda_and_apigw,
    },
    AwsRuleGroup {
        checks: &["AWS-ECR-01"],
        types: &["aws_ecr_repository"],
        run: check_ecr,
    },
    AwsRuleGroup {
        checks: &["AWS-LOG-01"],
        types: &["aws_cloudtrail"],
        run: check_cloudtrail,
    },
    AwsRuleGroup {
        checks: &["AWS-LOG-02"],
        types: &[
            "aws_lb",
            "aws_alb",
            "aws_elb",
            "aws_cloudfront_distribution",
            "aws_api_gateway_stage",
            "aws_elasticsearch_domain",
            "aws_opensearch_domain",
            "aws_db_instance",
        ],
        run: check_access_logs,
    },
    AwsRuleGroup {
        checks: &["AWS-KMS-01"],
        types: &["aws_kms_key"],
        run: check_kms_rotation,
    },
];

/// Runs all enabled non-IAM AWS rules across the Terraform model.
pub fn run_aws_rules(ctx: &mut RuleContext<'_>) {
    for group in AWS_RULES {
        if !ctx.out.filter().any(group.checks) {
            continue;
        }
        for &res_type in group.types {
            let instances: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
            for ri_idx in instances {
                (group.run)(ctx, ri_idx);
            }
        }
    }
}

/// Registers coverage mappings for all non-IAM AWS resource types.
pub fn register_aws_coverage(
    coverage: &mut BTreeMap<String, BTreeSet<&'static str>>,
    filter: &CheckFilter,
) {
    for group in AWS_RULES {
        for &res_type in group.types {
            register_coverage(coverage, res_type, group.checks, filter);
        }
    }
}

fn s3_linked(
    ri_idx: usize,
    companion: &str,
    model: &TfModel,
    state: &mut EvalState,
) -> LinkedResources {
    find_linked(companion, ri_idx, "bucket", &["bucket", "id"], model, state)
}

fn scalar_or_q(val: Option<&EvalValue>) -> String {
    val.and_then(EvalValue::as_scalar_string)
        .unwrap_or_else(|| "?".to_owned())
}

fn check_security_group(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let blocks = view.blocks("ingress", ctx.tf, &mut ctx.eval);
    for blk in blocks {
        let from = blk.get("from_port", ctx.tf, &mut ctx.eval);
        let to = blk.get("to_port", ctx.tf, &mut ctx.eval);
        let proto = blk.get("protocol", ctx.tf, &mut ctx.eval);
        let cidr4 = blk.get("cidr_blocks", ctx.tf, &mut ctx.eval);
        let cidr6 = blk.get("ipv6_cidr_blocks", ctx.tf, &mut ctx.eval);
        let cidr_ev = if blk.has("cidr_blocks") {
            blk.ev("cidr_blocks", cidr4.as_ref(), ctx.tf, &mut ctx.eval)
        } else {
            blk.ev("ipv6_cidr_blocks", cidr6.as_ref(), ctx.tf, &mut ctx.eval)
        };
        let ev = format!(
            "ingress {}-{}/{}: {cidr_ev}",
            scalar_or_q(from.as_ref()),
            scalar_or_q(to.as_ref()),
            scalar_or_q(proto.as_ref())
        );
        let line = blk.line_of("cidr_blocks");
        check_open_ingress(
            ctx,
            ri_idx,
            &IngressCheck {
                from: from.as_ref(),
                to: to.as_ref(),
                proto: proto.as_ref(),
                cidrs: vec![cidr4.as_ref(), cidr6.as_ref()],
                line,
                ev,
            },
            "AWS-NET-01",
            "AWS-NET-02",
        );
    }
}

fn check_sg_rule(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let rule_type = view.get("type", ctx.tf, &mut ctx.eval);
    if is_one_of(rule_type.as_ref(), &["ingress"]) == TriState::False {
        return;
    }
    let from = view.get("from_port", ctx.tf, &mut ctx.eval);
    let to = view.get("to_port", ctx.tf, &mut ctx.eval);
    let proto = view.get("protocol", ctx.tf, &mut ctx.eval);
    let cidr4 = view.get("cidr_blocks", ctx.tf, &mut ctx.eval);
    let cidr6 = view.get("ipv6_cidr_blocks", ctx.tf, &mut ctx.eval);
    let cidr_ev = if view.has("cidr_blocks") {
        view.ev("cidr_blocks", cidr4.as_ref(), ctx.tf, &mut ctx.eval)
    } else {
        view.ev("ipv6_cidr_blocks", cidr6.as_ref(), ctx.tf, &mut ctx.eval)
    };
    let ev = format!(
        "ingress {}-{}/{}: {cidr_ev}",
        scalar_or_q(from.as_ref()),
        scalar_or_q(to.as_ref()),
        scalar_or_q(proto.as_ref())
    );
    let line = view.line_of("cidr_blocks");
    check_open_ingress(
        ctx,
        ri_idx,
        &IngressCheck {
            from: from.as_ref(),
            to: to.as_ref(),
            proto: proto.as_ref(),
            cidrs: vec![cidr4.as_ref(), cidr6.as_ref()],
            line,
            ev,
        },
        "AWS-NET-01",
        "AWS-NET-02",
    );
}

fn check_vpc_sg_ingress_rule(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let proto = view.get("ip_protocol", ctx.tf, &mut ctx.eval);
    let is_all = classify_protocol(proto.as_ref()) == ProtoKind::All;
    let raw_from = view.get("from_port", ctx.tf, &mut ctx.eval);
    let raw_to = view.get("to_port", ctx.tf, &mut ctx.eval);
    let from = raw_from
        .clone()
        .or_else(|| is_all.then_some(EvalValue::Number(0.0)));
    let to = raw_to
        .clone()
        .or_else(|| is_all.then_some(EvalValue::Number(65535.0)));
    let cidr4 = view.get("cidr_ipv4", ctx.tf, &mut ctx.eval);
    let cidr6 = view.get("cidr_ipv6", ctx.tf, &mut ctx.eval);
    let has_v4 = view.has("cidr_ipv4");
    let line = view.line_of(if has_v4 { "cidr_ipv4" } else { "cidr_ipv6" });
    let cidr_ev = if has_v4 {
        view.ev("cidr_ipv4", cidr4.as_ref(), ctx.tf, &mut ctx.eval)
    } else {
        view.ev("cidr_ipv6", cidr6.as_ref(), ctx.tf, &mut ctx.eval)
    };
    let ev = format!(
        "ingress {}-{}/{}: {cidr_ev}",
        scalar_or_q(raw_from.as_ref()),
        scalar_or_q(raw_to.as_ref()),
        scalar_or_q(proto.as_ref())
    );
    check_open_ingress(
        ctx,
        ri_idx,
        &IngressCheck {
            from: from.as_ref(),
            to: to.as_ref(),
            proto: proto.as_ref(),
            cidrs: vec![cidr4.as_ref(), cidr6.as_ref()],
            line,
            ev,
        },
        "AWS-NET-01",
        "AWS-NET-02",
    );
}

fn check_eks_node_group(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    for blk in view.blocks("remote_access", ctx.tf, &mut ctx.eval) {
        if blk.has("ec2_ssh_key") && !blk.has("source_security_group_ids") {
            let key_ev = blk.ev("ec2_ssh_key", None, ctx.tf, &mut ctx.eval);
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "AWS-NET-01",
                    format!("remote_access {{ {key_ev} }} without source_security_group_ids: SSH open to the internet"),
                )
                .line(blk.line),
            );
        }
    }
}

struct NaclRuleInfo {
    no: i64,
    action: Option<String>,
    cidrs: [Option<EvalValue>; 2],
    proto: Option<EvalValue>,
    from: Option<i64>,
    to: Option<i64>,
    line: usize,
    ev: String,
}

fn nacl_covers_port(rule: &NaclRuleInfo, port: i64) -> bool {
    if classify_protocol(rule.proto.as_ref()) == ProtoKind::All {
        return true;
    }
    let (Some(from), Some(to)) = (rule.from, rule.to) else {
        return false;
    };
    (from == 0 && to == 0) || (from <= port && port <= to)
}

#[derive(Clone, Copy)]
enum NaclScope {
    AllRules,
    FirstRuleOnly,
}

fn eval_nacl_rules(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    rules: &[NaclRuleInfo],
    scope: NaclScope,
) {
    let targets = match scope {
        NaclScope::AllRules => rules,
        NaclScope::FirstRuleOnly => &rules[..rules.len().min(1)],
    };
    let res = ctx.tf.resource_of(&ctx.tf.res_instances[ri_idx]);
    for rule in targets {
        if rule.action.as_deref() != Some("allow") {
            continue;
        }
        let cidr_state = TriState::any(&[
            is_public_cidr(rule.cidrs[0].as_ref()),
            is_public_cidr(rule.cidrs[1].as_ref()),
        ]);
        if cidr_state == TriState::False {
            continue;
        }
        let all_ports = classify_protocol(rule.proto.as_ref()) == ProtoKind::All
            || rule
                .from
                .zip(rule.to)
                .is_some_and(|(f, t)| f <= 0 && t >= 65535);
        let sensitive: Vec<i64> = if all_ports {
            vec![22, 3389, 20, 21]
        } else {
            [22, 3389, 20, 21]
                .into_iter()
                .filter(|&p| nacl_covers_port(rule, p))
                .collect()
        };
        if sensitive.is_empty() {
            continue;
        }
        let blocked = sensitive.iter().all(|&port| {
            rules.iter().any(|deny| {
                deny.action.as_deref() == Some("deny")
                    && deny.no < rule.no
                    && is_public_cidr(deny.cidrs[0].as_ref()) != TriState::False
                    && nacl_covers_port(deny, port)
            })
        });
        if blocked {
            ctx.set_aside.push(SetAsideEntry {
                check: "AWS-NET-03".to_owned(),
                file: res.file.clone(),
                line: rule.line,
                resource: res.addr.clone(),
                reason: "a lower-numbered deny rule blocks the same ports".to_owned(),
            });
            continue;
        }
        let suffix = if all_ports {
            " (all ports)".to_owned()
        } else {
            let ports: Vec<String> = sensitive.iter().map(i64::to_string).collect();
            format!(" (covers {})", ports.join(", "))
        };
        let mut draft =
            FindingDraft::new("AWS-NET-03", format!("{}{suffix}", rule.ev)).line(rule.line);
        if cidr_state == TriState::Maybe {
            let why = rule
                .cidrs
                .iter()
                .find(|c| is_public_cidr(c.as_ref()) == TriState::Maybe)
                .and_then(|c| unresolved_reason(c.as_ref()))
                .unwrap_or_else(|| "source not resolvable".to_owned());
            draft = draft.unresolved(why);
        }
        ctx.out.tf(ctx.tf, ri_idx, draft);
    }
}

fn check_nacl(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let rules: Vec<NaclRuleInfo> = view
        .blocks("ingress", ctx.tf, &mut ctx.eval)
        .into_iter()
        .map(|blk| {
            let rule_no = blk.get("rule_no", ctx.tf, &mut ctx.eval);
            let action = blk.get("action", ctx.tf, &mut ctx.eval);
            let cidr4 = blk.get("cidr_block", ctx.tf, &mut ctx.eval);
            let cidr6 = blk.get("ipv6_cidr_block", ctx.tf, &mut ctx.eval);
            let proto = blk.get("protocol", ctx.tf, &mut ctx.eval);
            let from = blk.get("from_port", ctx.tf, &mut ctx.eval);
            let to = blk.get("to_port", ctx.tf, &mut ctx.eval);
            let cidr_disp = cidr4
                .as_ref()
                .and_then(EvalValue::as_scalar_string)
                .or_else(|| cidr6.as_ref().and_then(EvalValue::as_scalar_string))
                .unwrap_or_else(|| "?".to_owned());
            let ev = format!(
                "ingress rule {} {} {}-{}/{} from {cidr_disp}",
                scalar_or_q(rule_no.as_ref()),
                scalar_or_q(action.as_ref()),
                scalar_or_q(from.as_ref()),
                scalar_or_q(to.as_ref()),
                scalar_or_q(proto.as_ref()),
            );
            NaclRuleInfo {
                no: as_i64(rule_no.as_ref()).unwrap_or(0),
                action: action
                    .as_ref()
                    .and_then(EvalValue::as_scalar_string)
                    .map(|s| s.to_lowercase()),
                cidrs: [cidr4, cidr6],
                proto,
                from: as_i64(from.as_ref()),
                to: as_i64(to.as_ref()),
                line: blk.line,
                ev,
            }
        })
        .collect();
    eval_nacl_rules(ctx, ri_idx, &rules, NaclScope::AllRules);
}

fn check_nacl_rule(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let egress = view.get("egress", ctx.tf, &mut ctx.eval);
    if is_true(egress.as_ref()) != TriState::False {
        return;
    }
    let nacl_id_json = view
        .get("network_acl_id", ctx.tf, &mut ctx.eval)
        .map_or(Value::Null, |v| eval_to_json(&v))
        .to_string();
    let cur_mod = ctx.tf.res_instances[ri_idx].mod_id;

    let build_info = |v: &BodyView<'_>, line: usize, model: &TfModel, eval: &mut EvalState| {
        let rule_no = v.get("rule_number", model, eval);
        let action = v.get("rule_action", model, eval);
        let cidr4 = v.get("cidr_block", model, eval);
        let cidr6 = v.get("ipv6_cidr_block", model, eval);
        let proto = v.get("protocol", model, eval);
        let from = v.get("from_port", model, eval);
        let to = v.get("to_port", model, eval);
        let cidr_disp = cidr4
            .as_ref()
            .and_then(EvalValue::as_scalar_string)
            .or_else(|| cidr6.as_ref().and_then(EvalValue::as_scalar_string))
            .unwrap_or_else(|| "?".to_owned());
        let ev = format!(
            "rule {} {} {}-{}/{} from {cidr_disp}",
            scalar_or_q(rule_no.as_ref()),
            scalar_or_q(action.as_ref()),
            scalar_or_q(from.as_ref()),
            scalar_or_q(to.as_ref()),
            scalar_or_q(proto.as_ref()),
        );
        NaclRuleInfo {
            no: as_i64(rule_no.as_ref()).unwrap_or(0),
            action: action
                .as_ref()
                .and_then(EvalValue::as_scalar_string)
                .map(|s| s.to_lowercase()),
            cidrs: [cidr4, cidr6],
            proto,
            from: as_i64(from.as_ref()),
            to: as_i64(to.as_ref()),
            line,
            ev,
        }
    };

    let mut rules = vec![build_info(&view, view.line, ctx.tf, &mut ctx.eval)];
    let peers: Vec<usize> = ctx.tf.instances_of("aws_network_acl_rule").to_vec();
    for peer_idx in peers {
        if peer_idx == ri_idx || ctx.tf.res_instances[peer_idx].mod_id != cur_mod {
            continue;
        }
        let pv = ctx.tf.view_of(peer_idx);
        let peer_nacl_json = pv
            .get("network_acl_id", ctx.tf, &mut ctx.eval)
            .map_or(Value::Null, |v| eval_to_json(&v))
            .to_string();
        if peer_nacl_json != nacl_id_json {
            continue;
        }
        let peer_egress = pv.get("egress", ctx.tf, &mut ctx.eval);
        if is_false(peer_egress.as_ref()) != TriState::True && pv.has("egress") {
            continue;
        }
        let info = build_info(&pv, pv.line, ctx.tf, &mut ctx.eval);
        if info.action.as_deref() == Some("deny") {
            rules.push(info);
        }
    }
    eval_nacl_rules(ctx, ri_idx, &rules, NaclScope::FirstRuleOnly);
}

fn check_public_ip(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    const VERIFY: &str = "Is it a deliberate public endpoint (bastion, NAT instance, public subnet for load balancers) whose security group is restricted?";
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    let check_attr = |ctx: &mut RuleContext<'_>, blk: &BodyView<'_>, attr: &str| {
        let val = blk.get(attr, ctx.tf, &mut ctx.eval);
        let ev = blk.ev(attr, val.as_ref(), ctx.tf, &mut ctx.eval);
        let line = blk.line_of(attr);
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            is_true(val.as_ref()),
            FindingDraft::new("AWS-NET-04", ev)
                .line(line)
                .verify(VERIFY),
            unresolved_reason(val.as_ref()),
        );
    };
    match res_type {
        "aws_instance" | "aws_launch_configuration" => {
            check_attr(ctx, &view, "associate_public_ip_address");
        }
        "aws_subnet" => check_attr(ctx, &view, "map_public_ip_on_launch"),
        "aws_launch_template" => {
            for blk in view.blocks("network_interfaces", ctx.tf, &mut ctx.eval) {
                check_attr(ctx, &blk, "associate_public_ip_address");
            }
        }
        "aws_ecs_service" => {
            for blk in view.blocks("network_configuration", ctx.tf, &mut ctx.eval) {
                check_attr(ctx, &blk, "assign_public_ip");
            }
        }
        _ => {}
    }
}

fn check_default_sg(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "aws_default_security_group" {
        let ingress = view.blocks("ingress", ctx.tf, &mut ctx.eval);
        let egress = view.blocks("egress", ctx.tf, &mut ctx.eval);
        if let Some(first) = ingress.first().or_else(|| egress.first()) {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "AWS-NET-05",
                    format!(
                        "aws_default_security_group declares {} ingress and {} egress rule(s)",
                        ingress.len(),
                        egress.len()
                    ),
                )
                .line(first.line),
            );
        }
        return;
    }
    let linked = find_linked(
        "aws_default_security_group",
        ri_idx,
        "vpc_id",
        &[],
        ctx.tf,
        &mut ctx.eval,
    );
    if linked.hits.is_empty() {
        let mut draft = FindingDraft::new(
            "AWS-NET-05",
            "VPC created here with no aws_default_security_group that empties its default group",
        );
        if linked.maybe {
            draft = draft
                .unresolved("an aws_default_security_group with an unresolved vpc_id may cover it");
        }
        ctx.out.tf(ctx.tf, ri_idx, draft);
    }
}

fn check_vpc_flow_logs(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let linked = find_linked("aws_flow_log", ri_idx, "vpc_id", &[], ctx.tf, &mut ctx.eval);
    if linked.hits.is_empty() {
        let mut draft = FindingDraft::new(
            "AWS-NET-06",
            "no aws_flow_log with vpc_id pointing to this VPC",
        );
        if linked.maybe {
            draft = draft.unresolved("an aws_flow_log with an unresolved vpc_id may cover it");
        }
        ctx.out.tf(ctx.tf, ri_idx, draft);
    }
}

fn check_s3_acl(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    const VERIFY: &str =
        "Website or public-asset bucket? If so, record it with status by-design and say why.";
    let view = ctx.tf.view_of(ri_idx);
    let acl = view.get("acl", ctx.tf, &mut ctx.eval);
    let acl_ev = view.ev("acl", acl.as_ref(), ctx.tf, &mut ctx.eval);
    ctx.out.tri(
        ctx.tf,
        ri_idx,
        is_one_of(
            acl.as_ref(),
            &["public-read", "public-read-write", "authenticated-read"],
        ),
        FindingDraft::new("AWS-S3-01", acl_ev)
            .line(view.line_of("acl"))
            .verify(VERIFY),
        unresolved_reason(acl.as_ref()),
    );

    let mut grants = view.blocks("grant", ctx.tf, &mut ctx.eval);
    grants.extend(view.path(&["access_control_policy", "grant"], ctx.tf, &mut ctx.eval));
    for grant in grants {
        let mut uris = vec![grant.get("uri", ctx.tf, &mut ctx.eval)];
        for grantee in grant.blocks("grantee", ctx.tf, &mut ctx.eval) {
            uris.push(grantee.get("uri", ctx.tf, &mut ctx.eval));
        }
        if let Some(uri) = uris
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_scalar_string())
            .find(|s| RE_S3_PUBLIC_URI.is_match(s))
        {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("AWS-S3-01", format!("grant to {uri}"))
                    .line(grant.line)
                    .verify(VERIFY),
            );
        }
    }
}

fn check_s3_pab(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    const FLAGS: &[&str] = &[
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ];
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "aws_s3_bucket_public_access_block" {
        let mut missing = Vec::new();
        let mut maybe_flags = Vec::new();
        for &flag in FLAGS {
            let val = view.get(flag, ctx.tf, &mut ctx.eval);
            match is_not_true(val.as_ref()) {
                TriState::True => missing.push((flag, val)),
                TriState::Maybe => maybe_flags.push((flag, val)),
                TriState::False => {}
            }
        }
        if !missing.is_empty() {
            let line = view.line_of(missing[0].0);
            let parts: Vec<String> = missing
                .iter()
                .map(|(f, v)| {
                    if view.has(f) {
                        view.ev(f, v.as_ref(), ctx.tf, &mut ctx.eval)
                    } else {
                        format!("{f} absent (defaults to false)")
                    }
                })
                .collect();
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("AWS-S3-02", parts.join("; ")).line(line),
            );
        } else if !maybe_flags.is_empty() {
            let line = view.line_of(maybe_flags[0].0);
            let why = unresolved_reason(maybe_flags[0].1.as_ref())
                .unwrap_or_else(|| "flag not resolvable".to_owned());
            let parts: Vec<String> = maybe_flags
                .iter()
                .map(|(f, v)| view.ev(f, v.as_ref(), ctx.tf, &mut ctx.eval))
                .collect();
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("AWS-S3-02", parts.join("; "))
                    .line(line)
                    .unresolved(why),
            );
        }
        return;
    }

    if !ctx
        .tf
        .instances_of("aws_s3_account_public_access_block")
        .is_empty()
    {
        return;
    }
    let linked = s3_linked(
        ri_idx,
        "aws_s3_bucket_public_access_block",
        ctx.tf,
        &mut ctx.eval,
    );
    if linked.hits.is_empty() {
        let mut draft = FindingDraft::new(
            "AWS-S3-02",
            "no aws_s3_bucket_public_access_block for this bucket, and no account-level block in the folder",
        );
        if linked.maybe {
            draft =
                draft.unresolved("a public access block with an unresolved bucket may cover it");
        }
        ctx.out.tf(ctx.tf, ri_idx, draft);
    }
}

fn check_s3_hygiene(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let mut missing = Vec::new();
    let has_enc = !view
        .blocks(
            "server_side_encryption_configuration",
            ctx.tf,
            &mut ctx.eval,
        )
        .is_empty()
        || !s3_linked(
            ri_idx,
            "aws_s3_bucket_server_side_encryption_configuration",
            ctx.tf,
            &mut ctx.eval,
        )
        .hits
        .is_empty();
    if !has_enc {
        missing.push("encryption configuration");
    }

    let inline_ver = view
        .blocks("versioning", ctx.tf, &mut ctx.eval)
        .into_iter()
        .any(|b| is_true(b.get("enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True);
    let ext_ver = s3_linked(ri_idx, "aws_s3_bucket_versioning", ctx.tf, &mut ctx.eval)
        .hits
        .into_iter()
        .any(|h| {
            ctx.tf
                .view_of(h)
                .blocks("versioning_configuration", ctx.tf, &mut ctx.eval)
                .into_iter()
                .any(|vc| {
                    vc.get("status", ctx.tf, &mut ctx.eval)
                        .and_then(|v| v.as_scalar_string())
                        .as_deref()
                        == Some("Enabled")
                })
        });
    if !inline_ver && !ext_ver {
        missing.push("versioning");
    }

    let has_log = !view.blocks("logging", ctx.tf, &mut ctx.eval).is_empty()
        || !s3_linked(ri_idx, "aws_s3_bucket_logging", ctx.tf, &mut ctx.eval)
            .hits
            .is_empty();
    if !has_log {
        missing.push("access logging");
    }

    if !missing.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-S3-03", format!("missing: {}", missing.join(", "))),
        );
    }
}

fn check_db_public(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let val = view.get("publicly_accessible", ctx.tf, &mut ctx.eval);
    let ev = view.ev("publicly_accessible", val.as_ref(), ctx.tf, &mut ctx.eval);
    ctx.out.tri(
        ctx.tf,
        ri_idx,
        is_true(val.as_ref()),
        FindingDraft::new("AWS-DB-01", ev)
            .line(view.line_of("publicly_accessible"))
            .verify("Not a finding if the instance sits in private subnets only and its security group admits no internet source: say which you verified."),
        unresolved_reason(val.as_ref()),
    );
}

fn check_search_public(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    if view.blocks("vpc_options", ctx.tf, &mut ctx.eval).is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-DB-01", "no vpc_options: the domain has a public endpoint")
                .verify("If the access policy limits principals to specific roles or IP ranges, it is high, not critical: say so."),
        );
    }
}

fn check_snapshot_and_mwaa(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "aws_mwaa_environment" {
        let val = view.get("webserver_access_mode", ctx.tf, &mut ctx.eval);
        let ev = view.ev("webserver_access_mode", val.as_ref(), ctx.tf, &mut ctx.eval);
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            is_one_of(val.as_ref(), &["PUBLIC_ONLY"]),
            FindingDraft::new("AWS-DB-01", ev).line(view.line_of("webserver_access_mode")),
            unresolved_reason(val.as_ref()),
        );
        return;
    }
    let val = view.get("shared_accounts", ctx.tf, &mut ctx.eval);
    let is_all = val.as_ref().is_some_and(|v| {
        flatten_value(v)
            .iter()
            .any(|item| item.as_str() == Some("all"))
    });
    if is_all {
        let ev = view.ev("shared_accounts", val.as_ref(), ctx.tf, &mut ctx.eval);
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-DB-01", ev).line(view.line_of("shared_accounts")),
        );
    }
}

fn emit_enc_rest(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    state: TriState,
    blk: &BodyView<'_>,
    attr: &str,
    custom_ev: Option<String>,
) {
    let val = blk.get(attr, ctx.tf, &mut ctx.eval);
    let ev = custom_ev.unwrap_or_else(|| {
        if blk.has(attr) {
            blk.ev(attr, val.as_ref(), ctx.tf, &mut ctx.eval)
        } else {
            format!("{attr} absent (unencrypted by default)")
        }
    });
    ctx.out.tri(
        ctx.tf,
        ri_idx,
        state,
        FindingDraft::new("AWS-ENC-01", ev).line(blk.line_of(attr)),
        unresolved_reason(val.as_ref()),
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "covers all 16 AWS storage resource types"
)]
fn check_enc_at_rest(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    let ebs_default = ctx
        .tf
        .instances_of("aws_ebs_encryption_by_default")
        .to_vec()
        .into_iter()
        .any(|id| {
            let v = ctx.tf.view_of(id).get("enabled", ctx.tf, &mut ctx.eval);
            is_false(v.as_ref()) == TriState::False
        });

    match res_type {
        "aws_ebs_volume" => {
            if !ebs_default {
                let v = view.get("encrypted", ctx.tf, &mut ctx.eval);
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_not_true(v.as_ref()),
                    &view,
                    "encrypted",
                    None,
                );
            }
        }
        "aws_instance" | "aws_launch_configuration" => {
            if ebs_default {
                return;
            }
            let roots = view.blocks("root_block_device", ctx.tf, &mut ctx.eval);
            if roots.is_empty() {
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    TriState::True,
                    &view,
                    "root_block_device",
                    Some("no root_block_device with encrypted = true (the root volume is unencrypted unless the AMI or the account default encrypts it)".to_owned()),
                );
            }
            let mut devs = roots;
            devs.extend(view.blocks("ebs_block_device", ctx.tf, &mut ctx.eval));
            for dev in devs {
                if dev.has("snapshot_id") && !dev.has("encrypted") {
                    continue;
                }
                let v = dev.get("encrypted", ctx.tf, &mut ctx.eval);
                let ev = if dev.has("encrypted") {
                    format!(
                        "{} on a block device",
                        dev.ev("encrypted", v.as_ref(), ctx.tf, &mut ctx.eval)
                    )
                } else {
                    "block device without encrypted = true".to_owned()
                };
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_not_true(v.as_ref()),
                    &dev,
                    "encrypted",
                    Some(ev),
                );
            }
        }
        "aws_launch_template" => {
            if ebs_default {
                return;
            }
            for bdm in view.blocks("block_device_mappings", ctx.tf, &mut ctx.eval) {
                for ebs in bdm.blocks("ebs", ctx.tf, &mut ctx.eval) {
                    let v = ebs.get("encrypted", ctx.tf, &mut ctx.eval);
                    let ev = if ebs.has("encrypted") {
                        format!(
                            "block_device_mappings.ebs: {}",
                            ebs.ev("encrypted", v.as_ref(), ctx.tf, &mut ctx.eval)
                        )
                    } else {
                        "block_device_mappings.ebs without encrypted = true".to_owned()
                    };
                    emit_enc_rest(
                        ctx,
                        ri_idx,
                        is_not_true(v.as_ref()),
                        &ebs,
                        "encrypted",
                        Some(ev),
                    );
                }
            }
        }
        "aws_db_instance" => {
            if !view.has("replicate_source_db") {
                let v = view.get("storage_encrypted", ctx.tf, &mut ctx.eval);
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_not_true(v.as_ref()),
                    &view,
                    "storage_encrypted",
                    None,
                );
            }
        }
        "aws_rds_cluster" => {
            if view
                .get("engine_mode", ctx.tf, &mut ctx.eval)
                .and_then(|v| v.as_scalar_string())
                .as_deref()
                != Some("serverless")
            {
                let v = view.get("storage_encrypted", ctx.tf, &mut ctx.eval);
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_not_true(v.as_ref()),
                    &view,
                    "storage_encrypted",
                    None,
                );
            }
        }
        "aws_redshift_cluster" | "aws_efs_file_system" => {
            let v = view.get("encrypted", ctx.tf, &mut ctx.eval);
            emit_enc_rest(
                ctx,
                ri_idx,
                is_not_true(v.as_ref()),
                &view,
                "encrypted",
                None,
            );
        }
        "aws_neptune_cluster" | "aws_docdb_cluster" => {
            let v = view.get("storage_encrypted", ctx.tf, &mut ctx.eval);
            emit_enc_rest(
                ctx,
                ri_idx,
                is_not_true(v.as_ref()),
                &view,
                "storage_encrypted",
                None,
            );
        }
        "aws_elasticache_replication_group" => {
            let v = view.get("at_rest_encryption_enabled", ctx.tf, &mut ctx.eval);
            emit_enc_rest(
                ctx,
                ri_idx,
                is_not_true(v.as_ref()),
                &view,
                "at_rest_encryption_enabled",
                None,
            );
        }
        "aws_elasticsearch_domain" | "aws_opensearch_domain" => {
            if let Some(blk) = view.block("encrypt_at_rest", ctx.tf, &mut ctx.eval) {
                let v = blk.get("enabled", ctx.tf, &mut ctx.eval);
                let ev = format!(
                    "encrypt_at_rest {{ {} }}",
                    blk.ev("enabled", v.as_ref(), ctx.tf, &mut ctx.eval)
                );
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_not_true(v.as_ref()),
                    &blk,
                    "enabled",
                    Some(ev),
                );
            } else {
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    TriState::True,
                    &view,
                    "encrypt_at_rest",
                    Some("encrypt_at_rest absent".to_owned()),
                );
            }
        }
        "aws_sqs_queue" => {
            if !view.has("kms_master_key_id") {
                let v = view.get("sqs_managed_sse_enabled", ctx.tf, &mut ctx.eval);
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    is_false(v.as_ref()),
                    &view,
                    "sqs_managed_sse_enabled",
                    None,
                );
            }
        }
        "aws_sns_topic" => {
            if !view.has("kms_master_key_id") {
                emit_enc_rest(
                    ctx,
                    ri_idx,
                    TriState::True,
                    &view,
                    "kms_master_key_id",
                    Some("kms_master_key_id absent (topic not encrypted)".to_owned()),
                );
            }
        }
        "aws_kinesis_stream" => {
            let state = if view.has("encryption_type") {
                let v = view.get("encryption_type", ctx.tf, &mut ctx.eval);
                is_one_of(v.as_ref(), &["NONE"])
            } else {
                TriState::True
            };
            emit_enc_rest(ctx, ri_idx, state, &view, "encryption_type", None);
        }
        _ => {}
    }
}

fn redirects_to_https(view: &BodyView<'_>, model: &TfModel, eval: &mut EvalState) -> bool {
    view.blocks("default_action", model, eval)
        .into_iter()
        .any(|act| {
            act.get("type", model, eval)
                .and_then(|v| v.as_scalar_string())
                .as_deref()
                == Some("redirect")
                && act.blocks("redirect", model, eval).into_iter().any(|r| {
                    r.get("protocol", model, eval)
                        .and_then(|v| v.as_scalar_string())
                        .is_some_and(|p| p.eq_ignore_ascii_case("HTTPS"))
                })
        })
}

#[expect(
    clippy::too_many_lines,
    reason = "covers all 6 AWS in-transit encryption resource types"
)]
fn check_enc_in_transit(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    match res_type {
        "aws_lb_listener" | "aws_alb_listener" => {
            let proto = view.get("protocol", ctx.tf, &mut ctx.eval);
            if is_one_of(proto.as_ref(), &["HTTP"]) == TriState::True
                && !redirects_to_https(&view, ctx.tf, &mut ctx.eval)
            {
                let ev = view.ev("protocol", proto.as_ref(), ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("AWS-ENC-02", format!("{ev} without a redirect to HTTPS"))
                        .line(view.line_of("protocol")),
                );
            }
            let ssl = view.get("ssl_policy", ctx.tf, &mut ctx.eval);
            if let Some(pol) = ssl.as_ref().and_then(EvalValue::as_scalar_string)
                && RE_OLD_TLS.is_match(&pol)
            {
                let ev = view.ev("ssl_policy", ssl.as_ref(), ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("AWS-ENC-02", format!("{ev} allows TLS older than 1.2"))
                        .line(view.line_of("ssl_policy")),
                );
            }
        }
        "aws_cloudfront_distribution" => {
            let mut behaviors = view.blocks("default_cache_behavior", ctx.tf, &mut ctx.eval);
            behaviors.extend(view.blocks("ordered_cache_behavior", ctx.tf, &mut ctx.eval));
            for beh in behaviors {
                let v = beh.get("viewer_protocol_policy", ctx.tf, &mut ctx.eval);
                let ev = beh.ev("viewer_protocol_policy", v.as_ref(), ctx.tf, &mut ctx.eval);
                ctx.out.tri(
                    ctx.tf,
                    ri_idx,
                    is_one_of(v.as_ref(), &["allow-all"]),
                    FindingDraft::new("AWS-ENC-02", ev).line(beh.line_of("viewer_protocol_policy")),
                    unresolved_reason(v.as_ref()),
                );
            }
        }
        "aws_elasticsearch_domain" | "aws_opensearch_domain" => {
            let mut issues = Vec::new();
            let ep = view.block("domain_endpoint_options", ctx.tf, &mut ctx.eval);
            let https_off = ep.as_ref().is_none_or(|b| {
                is_not_true(b.get("enforce_https", ctx.tf, &mut ctx.eval).as_ref())
                    == TriState::True
            });
            if https_off {
                issues.push("domain_endpoint_options.enforce_https not true");
            }
            let n2n = view.block("node_to_node_encryption", ctx.tf, &mut ctx.eval);
            let n2n_off = n2n.as_ref().is_none_or(|b| {
                is_not_true(b.get("enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
            });
            if n2n_off {
                issues.push("node_to_node_encryption not enabled");
            }
            if !issues.is_empty() {
                let line = ep.as_ref().or(n2n.as_ref()).map_or(
                    ctx.tf
                        .resource_of(&ctx.tf.res_instances[ri_idx])
                        .range
                        .start,
                    |b| b.line,
                );
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("AWS-ENC-02", issues.join("; ")).line(line),
                );
            }
        }
        "aws_elasticache_replication_group" => {
            let v = view.get("transit_encryption_enabled", ctx.tf, &mut ctx.eval);
            let ev = if view.has("transit_encryption_enabled") {
                view.ev(
                    "transit_encryption_enabled",
                    v.as_ref(),
                    ctx.tf,
                    &mut ctx.eval,
                )
            } else {
                "transit_encryption_enabled absent (off)".to_owned()
            };
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                is_not_true(v.as_ref()),
                FindingDraft::new("AWS-ENC-02", ev)
                    .line(view.line_of("transit_encryption_enabled")),
                unresolved_reason(v.as_ref()),
            );
        }
        _ => {}
    }
}

fn check_imds(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let Some(meta) = view.block("metadata_options", ctx.tf, &mut ctx.eval) else {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new(
                "AWS-EC2-01",
                "no metadata_options block: IMDSv1 allowed (http_tokens defaults to optional)",
            ),
        );
        return;
    };
    let ep = meta.get("http_endpoint", ctx.tf, &mut ctx.eval);
    if is_one_of(ep.as_ref(), &["disabled"]) == TriState::True {
        return;
    }
    let tokens = meta.get("http_tokens", ctx.tf, &mut ctx.eval);
    let req = is_one_of(tokens.as_ref(), &["required"]);
    let state = if meta.has("http_tokens") {
        match req {
            TriState::True => TriState::False,
            TriState::Maybe => TriState::Maybe,
            TriState::False => TriState::True,
        }
    } else {
        TriState::True
    };
    let ev = if meta.has("http_tokens") {
        format!(
            "metadata_options {{ {} }}",
            meta.ev("http_tokens", tokens.as_ref(), ctx.tf, &mut ctx.eval)
        )
    } else {
        "metadata_options without http_tokens (defaults to optional)".to_owned()
    };
    ctx.out.tri(
        ctx.tf,
        ri_idx,
        state,
        FindingDraft::new("AWS-EC2-01", ev).line(meta.line_of("http_tokens")),
        unresolved_reason(tokens.as_ref()),
    );
}

fn check_privileged_container(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    if res_type == "aws_codebuild_project" {
        for env_blk in view.blocks("environment", ctx.tf, &mut ctx.eval) {
            let v = env_blk.get("privileged_mode", ctx.tf, &mut ctx.eval);
            let ev = format!(
                "environment {{ {} }}",
                env_blk.ev("privileged_mode", v.as_ref(), ctx.tf, &mut ctx.eval)
            );
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                is_true(v.as_ref()),
                FindingDraft::new("AWS-EC2-02", ev)
                    .line(env_blk.line_of("privileged_mode"))
                    .verify("If the project builds Docker images and needs it, lower to medium and say so."),
                unresolved_reason(v.as_ref()),
            );
        }
        return;
    }
    let attr = if res_type == "aws_ecs_task_definition" {
        "container_definitions"
    } else {
        "container_properties"
    };
    let raw = view.get(attr, ctx.tf, &mut ctx.eval);
    let parsed = parse_json_doc(raw.as_ref());
    if let Some(doc) = &parsed {
        let items: Vec<&Value> = match doc {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(_) => vec![doc],
            _ => Vec::new(),
        };
        for item in items {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let priv_flag = obj.get("privileged");
            if priv_flag == Some(&Value::Bool(true))
                || priv_flag.and_then(Value::as_str) == Some("true")
            {
                let cname = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map_or_else(String::new, |n| format!("\"{n}\" "));
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new(
                        "AWS-EC2-02",
                        format!("{attr}: container {cname}has \"privileged\": true"),
                    )
                    .line(view.line_of(attr)),
                );
            }
        }
    } else if let Some(EvalValue::Unknown(u)) = &raw {
        let partial = u.partial.as_deref().unwrap_or("");
        if RE_PRIVILEGED_JSON.is_match(partial) {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new("AWS-EC2-02", format!("{attr} mentions \"privileged\""))
                    .line(view.line_of(attr))
                    .unresolved(u.why.clone()),
            );
        }
    }
}

fn check_eks_cluster(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    for vpc in view.blocks("vpc_config", ctx.tf, &mut ctx.eval) {
        let pub_access = vpc.get("endpoint_public_access", ctx.tf, &mut ctx.eval);
        let pub_off = if vpc.has("endpoint_public_access") {
            is_false(pub_access.as_ref())
        } else {
            TriState::False
        };
        if pub_off == TriState::True {
            continue;
        }
        let cidrs = vpc.get("public_access_cidrs", ctx.tf, &mut ctx.eval);
        let cidr_open = if cidrs.is_none() {
            TriState::True
        } else {
            is_public_cidr(cidrs.as_ref())
        };
        let state = if pub_off == TriState::Maybe {
            TriState::all(&[cidr_open, TriState::Maybe])
        } else {
            cidr_open
        };
        let line_attr = if vpc.has("public_access_cidrs") {
            "public_access_cidrs"
        } else {
            "endpoint_public_access"
        };
        let ep_ev = if vpc.has("endpoint_public_access") {
            vpc.ev(
                "endpoint_public_access",
                pub_access.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "endpoint_public_access absent (defaults to true)".to_owned()
        };
        let cidr_ev = if cidrs.is_none() {
            "public_access_cidrs absent (0.0.0.0/0)".to_owned()
        } else {
            vpc.ev("public_access_cidrs", cidrs.as_ref(), ctx.tf, &mut ctx.eval)
        };
        ctx.out.tri(
            ctx.tf,
            ri_idx,
            state,
            FindingDraft::new("AWS-EKS-01", format!("vpc_config: {ep_ev}; {cidr_ev}"))
                .line(vpc.line_of(line_attr)),
            unresolved_reason(cidrs.as_ref()).or_else(|| unresolved_reason(pub_access.as_ref())),
        );
    }

    let mut issues = Vec::new();
    let has_secrets_enc = view
        .blocks("encryption_config", ctx.tf, &mut ctx.eval)
        .into_iter()
        .any(|ec| {
            ec.get("resources", ctx.tf, &mut ctx.eval).is_some_and(|v| {
                flatten_value(&v)
                    .iter()
                    .any(|x| x.as_str() == Some("secrets"))
            })
        });
    if !has_secrets_enc {
        issues.push("no encryption_config for secrets".to_owned());
    }
    let logs_val = view.get("enabled_cluster_log_types", ctx.tf, &mut ctx.eval);
    if !logs_val.as_ref().is_some_and(EvalValue::is_unknown) {
        let present: Vec<&str> = logs_val.as_ref().map_or_else(Vec::new, |v| {
            flatten_value(v)
                .into_iter()
                .filter_map(EvalValue::as_str)
                .collect()
        });
        let missing: Vec<&str> = ["api", "audit", "authenticator"]
            .into_iter()
            .filter(|req| !present.contains(req))
            .collect();
        if !missing.is_empty() {
            issues.push(format!(
                "enabled_cluster_log_types lacks {}",
                missing.join(", ")
            ));
        }
    }
    if !issues.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-EKS-02", issues.join("; ")),
        );
    }
}

fn check_lambda_and_apigw(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    const VERIFY: &str = "Public by design (a webhook that verifies a signature, a public read API)? Then record it with status by-design, lowered to medium, and say why.";
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    match res_type {
        "aws_lambda_function_url" => {
            let v = view.get("authorization_type", ctx.tf, &mut ctx.eval);
            let ev = view.ev("authorization_type", v.as_ref(), ctx.tf, &mut ctx.eval);
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                is_one_of(v.as_ref(), &["NONE"]),
                FindingDraft::new("AWS-LAMBDA-01", ev)
                    .line(view.line_of("authorization_type"))
                    .verify(VERIFY),
                unresolved_reason(v.as_ref()),
            );
        }
        "aws_api_gateway_method" => {
            let method = view.get("http_method", ctx.tf, &mut ctx.eval);
            if is_one_of(method.as_ref(), &["OPTIONS"]) == TriState::True {
                return;
            }
            let auth = view.get("authorization", ctx.tf, &mut ctx.eval);
            let auth_ev = view.ev("authorization", auth.as_ref(), ctx.tf, &mut ctx.eval);
            let m_disp = method
                .as_ref()
                .and_then(EvalValue::as_scalar_string)
                .unwrap_or_else(|| "a method".to_owned());
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                is_one_of(auth.as_ref(), &["NONE"]),
                FindingDraft::new("AWS-LAMBDA-01", format!("{auth_ev} on {m_disp}"))
                    .line(view.line_of("authorization"))
                    .verify(VERIFY),
                unresolved_reason(auth.as_ref()),
            );
        }
        "aws_apigatewayv2_route" => {
            let auth = view.get("authorization_type", ctx.tf, &mut ctx.eval);
            let state = if view.has("authorization_type") {
                is_one_of(auth.as_ref(), &["NONE"])
            } else {
                TriState::True
            };
            let ev = if view.has("authorization_type") {
                view.ev("authorization_type", auth.as_ref(), ctx.tf, &mut ctx.eval)
            } else {
                let rk = view
                    .get("route_key", ctx.tf, &mut ctx.eval)
                    .and_then(|v| v.as_scalar_string())
                    .unwrap_or_else(|| "the route".to_owned());
                format!("authorization_type absent (NONE) on {rk}")
            };
            ctx.out.tri(
                ctx.tf,
                ri_idx,
                state,
                FindingDraft::new("AWS-LAMBDA-01", ev)
                    .line(view.line_of("authorization_type"))
                    .verify(VERIFY),
                unresolved_reason(auth.as_ref()),
            );
        }
        _ => {}
    }
}

fn check_ecr(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let mut issues = Vec::new();
    let mutability = view.get("image_tag_mutability", ctx.tf, &mut ctx.eval);
    if is_one_of(
        mutability.as_ref(),
        &["IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION"],
    ) != TriState::True
    {
        issues.push(if view.has("image_tag_mutability") {
            view.ev(
                "image_tag_mutability",
                mutability.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "image_tag_mutability absent (MUTABLE)".to_owned()
        });
    }
    let scans = view
        .blocks("image_scanning_configuration", ctx.tf, &mut ctx.eval)
        .into_iter()
        .any(|b| is_true(b.get("scan_on_push", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True);
    if !scans {
        issues.push("scan_on_push not true".to_owned());
    }
    if !issues.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-ECR-01", issues.join("; ")),
        );
    }
}

fn check_cloudtrail(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let mut issues = Vec::new();
    let multi = view.get("is_multi_region_trail", ctx.tf, &mut ctx.eval);
    if is_not_true(multi.as_ref()) == TriState::True {
        issues.push(if view.has("is_multi_region_trail") {
            view.ev(
                "is_multi_region_trail",
                multi.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "is_multi_region_trail absent (false)".to_owned()
        });
    }
    let val_flag = view.get("enable_log_file_validation", ctx.tf, &mut ctx.eval);
    if is_not_true(val_flag.as_ref()) == TriState::True {
        issues.push(if view.has("enable_log_file_validation") {
            view.ev(
                "enable_log_file_validation",
                val_flag.as_ref(),
                ctx.tf,
                &mut ctx.eval,
            )
        } else {
            "enable_log_file_validation absent (false)".to_owned()
        });
    }
    let logging = view.get("enable_logging", ctx.tf, &mut ctx.eval);
    if is_false(logging.as_ref()) == TriState::True {
        issues.push(view.ev("enable_logging", logging.as_ref(), ctx.tf, &mut ctx.eval));
    }
    if !issues.is_empty() {
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-LOG-01", issues.join("; ")),
        );
    }
}

fn check_access_logs(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let res_type = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .res_type
        .as_str();
    let msg: Option<&str> = match res_type {
        "aws_lb" | "aws_alb" | "aws_elb" => {
            if view
                .get("load_balancer_type", ctx.tf, &mut ctx.eval)
                .and_then(|v| v.as_scalar_string())
                .as_deref()
                == Some("gateway")
            {
                return;
            }
            let al = view.block("access_logs", ctx.tf, &mut ctx.eval);
            let off = match al {
                None => true,
                Some(ref b) => {
                    is_false(b.get("enabled", ctx.tf, &mut ctx.eval).as_ref()) == TriState::True
                        || (res_type != "aws_elb" && !b.has("enabled"))
                }
            };
            off.then_some("access_logs not enabled")
        }
        "aws_cloudfront_distribution" => view
            .block("logging_config", ctx.tf, &mut ctx.eval)
            .is_none()
            .then_some("no logging_config"),
        "aws_api_gateway_stage" => view
            .block("access_log_settings", ctx.tf, &mut ctx.eval)
            .is_none()
            .then_some("no access_log_settings"),
        "aws_elasticsearch_domain" | "aws_opensearch_domain" => view
            .blocks("log_publishing_options", ctx.tf, &mut ctx.eval)
            .is_empty()
            .then_some("no log_publishing_options"),
        "aws_db_instance" => {
            let exports = view.get("enabled_cloudwatch_logs_exports", ctx.tf, &mut ctx.eval);
            let empty = match exports {
                None => true,
                Some(EvalValue::List(ref l)) => l.is_empty(),
                _ => false,
            };
            empty.then_some("enabled_cloudwatch_logs_exports absent")
        }
        _ => None,
    };
    if let Some(evidence) = msg {
        ctx.out
            .tf(ctx.tf, ri_idx, FindingDraft::new("AWS-LOG-02", evidence));
    }
}

fn check_kms_rotation(ctx: &mut RuleContext<'_>, ri_idx: usize) {
    let view = ctx.tf.view_of(ri_idx);
    let spec = view
        .get("customer_master_key_spec", ctx.tf, &mut ctx.eval)
        .or_else(|| view.get("key_spec", ctx.tf, &mut ctx.eval))
        .and_then(|v| v.as_scalar_string());
    if let Some(ref s) = spec
        && s != "SYMMETRIC_DEFAULT"
    {
        return;
    }
    let rot = view.get("enable_key_rotation", ctx.tf, &mut ctx.eval);
    if is_not_true(rot.as_ref()) == TriState::True {
        let ev = if view.has("enable_key_rotation") {
            view.ev("enable_key_rotation", rot.as_ref(), ctx.tf, &mut ctx.eval)
        } else {
            "enable_key_rotation absent (false)".to_owned()
        };
        ctx.out.tf(
            ctx.tf,
            ri_idx,
            FindingDraft::new("AWS-KMS-01", ev).line(view.line_of("enable_key_rotation")),
        );
    }
}

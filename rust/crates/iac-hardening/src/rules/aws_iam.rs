//! AWS IAM, trust policy, resource policy, and remote-module administrator checks
//! (`AWS-IAM-01`..`AWS-IAM-06`, `AWS-RES-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;

use crate::eval::{EvalValue, ResourceRef, flatten_value, has_placeholder, json_to_eval};
use crate::hcl_parser::{Attribute, Block, Expr, ExprKind, LiteralValue, TemplatePart};
use crate::rules::{
    CheckFilter, Finding, FindingDraft, FindingStatus, RuleContext, SetAsideEntry, Severity,
    UnreadPolicyEntry, parse_json_doc, register_coverage,
};
use crate::tf_model::{BodyView, EvalState, ModuleCallKind, TfModel};

/// All 7 IAM and resource-policy checks handled by this module.
pub const AWS_IAM_CHECKS: &[&str] = &[
    "AWS-IAM-01",
    "AWS-IAM-02",
    "AWS-IAM-03",
    "AWS-IAM-04",
    "AWS-IAM-05",
    "AWS-RES-01",
    "AWS-IAM-06",
];

const IDENTITY_POLICY_ATTRS: &[(&str, &str)] = &[
    ("aws_iam_policy", "policy"),
    ("aws_iam_role_policy", "policy"),
    ("aws_iam_user_policy", "policy"),
    ("aws_iam_group_policy", "policy"),
    ("aws_ssoadmin_permission_set_inline_policy", "inline_policy"),
];

const RESOURCE_POLICY_ATTRS: &[(&str, &str)] = &[
    ("aws_s3_bucket_policy", "policy"),
    ("aws_s3_bucket", "policy"),
    ("aws_sqs_queue_policy", "policy"),
    ("aws_sqs_queue", "policy"),
    ("aws_sns_topic_policy", "policy"),
    ("aws_sns_topic", "policy"),
    ("aws_ecr_repository_policy", "policy"),
    ("aws_kms_key", "policy"),
    ("aws_glacier_vault", "access_policy"),
    ("aws_elasticsearch_domain_policy", "access_policies"),
    ("aws_elasticsearch_domain", "access_policies"),
    ("aws_opensearch_domain_policy", "access_policies"),
    ("aws_opensearch_domain", "access_policies"),
    ("aws_secretsmanager_secret_policy", "policy"),
    ("aws_secretsmanager_secret", "policy"),
    ("aws_cloudwatch_log_resource_policy", "policy_document"),
    ("aws_ecr_registry_policy", "policy"),
    ("aws_s3control_access_point_policy", "policy"),
];

const MANAGED_POLICY_ATTRS: &[(&str, &str)] = &[
    ("aws_iam_role_policy_attachment", "policy_arn"),
    ("aws_iam_user_policy_attachment", "policy_arn"),
    ("aws_iam_group_policy_attachment", "policy_arn"),
    ("aws_iam_policy_attachment", "policy_arn"),
    (
        "aws_ssoadmin_managed_policy_attachment",
        "managed_policy_arn",
    ),
    ("aws_iam_role_policy_attachments_exclusive", "policy_arns"),
    ("aws_iam_role", "managed_policy_arns"),
];

const NARROWING_IDENTITY_CONDS: &[&str] = &[
    "kms:viaservice",
    "kms:calleraccount",
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:resourcetag/",
    "aws:requestedregion",
    "iam:passedtoservice",
    "iam:awsservicename",
    "ec2:resourcetag/",
    "aws:sourcevpce",
    "aws:sourcevpc",
    "aws:principalorgid",
    "aws:resourceaccount",
    "aws:resourceorgid",
    "aws:calledvia",
    "aws:sourceorgid",
    "s3:resourceaccount",
    "iam:permissionsboundary",
    "iam:policyarn",
    "ssm:resourcetag/",
    "secretsmanager:resourcetag/",
    "aws:resourceorgpaths",
    "organizations:policytype",
    "organizations:serviceprincipal",
    "*:resourcetag/",
];

const NARROWING_TRUST_CONDS: &[&str] = &[
    "aws:principalorgid",
    "aws:principalarn",
    "sts:externalid",
    "aws:principalaccount",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:principalorgpaths",
    "aws:sourceorgid",
];

const NARROWING_RESOURCE_CONDS: &[&str] = &[
    "aws:sourcearn",
    "aws:sourceaccount",
    "aws:principalorgid",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:sourcevpc",
    "aws:principalarn",
    "aws:principalaccount",
    "aws:principalorgpaths",
    "aws:sourceorgid",
    "aws:sourceowner",
    "kms:calleraccount",
    "kms:viaservice",
    "aws:userid",
    "aws:principalservicename",
    "s3:dataaccesspointaccount",
    "aws:sourceorgpaths",
];

const PRIVESC_ACTIONS: &[&str] = &[
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:updateassumerolepolicy",
    "iam:addusertogroup",
    "sts:assumerole",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "ssm:getparametersbypath",
    "kms:decrypt",
    "s3:putbucketpolicy",
    "s3:putbucketacl",
    "ec2:modifyinstanceattribute",
    "ec2:authorizesecuritygroupingress",
    "es:updatedomainconfig",
    "es:updateelasticsearchdomainconfig",
    "es:createelasticsearchdomain",
    "lambda:addpermission",
    "lambda:updatefunctioncode",
    "sqs:setqueueattributes",
    "sns:settopicattributes",
    "ecr:setrepositorypolicy",
    "kms:putkeypolicy",
    "glacier:setvaultaccesspolicy",
    "kms:creategrant",
];

const SAFE_WILDCARD_EXACT_ACTIONS: &[&str] = &[
    "ecr:getauthorizationtoken",
    "sts:getcalleridentity",
    "cloudwatch:putmetricdata",
    "xray:puttracesegments",
    "xray:puttelemetryrecords",
    "ec2:createnetworkinterface",
    "ec2:deletenetworkinterface",
    "ec2:assignprivateipaddresses",
    "ec2:unassignprivateipaddresses",
    "s3:listallmybuckets",
    "sts:decodeauthorizationmessage",
    "tag:getresources",
    "cloudwatch:getmetricdata",
    "cloudwatch:getmetricstatistics",
    "logs:createloggroup",
    "logs:createlogstream",
    "logs:putlogevents",
    "ec2:createtags",
    "kms:createkey",
    "kms:generaterandom",
    "iam:createservicelinkedrole",
    "route53:getchange",
    "acm:requestcertificate",
    "pricing:getproducts",
    "ce:getcostandusage",
    "ssmmessages:createcontrolchannel",
    "ssmmessages:createdatachannel",
    "ssmmessages:opencontrolchannel",
    "ssmmessages:opendatachannel",
    "ec2messages:acknowledgemessage",
    "ec2messages:deletemessage",
    "ec2messages:failmessage",
    "ec2messages:getendpoint",
    "ec2messages:getmessages",
    "ec2messages:sendreply",
    "ssm:updateinstanceinformation",
];

const DATA_GET_SERVICES: &[&str] = &[
    "s3",
    "dynamodb",
    "sqs",
    "kinesis",
    "firehose",
    "glue",
    "athena",
    "ecr",
    "codecommit",
    "logs",
    "rds-data",
    "secretsmanager",
    "ssm",
    "kms",
    "elasticfilesystem",
    "es",
    "redshift-data",
    "timestream",
];

static RE_DATA_WRITE_VERB: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(put|delete|create|update|modify|send|write|invoke|terminate|run|start|stop|publish|upload|replace|restore|copy|remove|set|attach|detach|batch|receive|scan|query|import|export|reboot|associate|disassociate|authorize|revoke|enable|disable|register|deregister|initiate|complete|abort|execute|change|reset|cancel|apply|purge|getobject|getitem|getrecords|getsecretvalue|getparameter|decrypt|encrypt|generatedatakey|reencrypt|sign|issue|getdownloadurlforlayer|batchgetimage)")
        .expect("valid regex")
});
static RE_WILDCARD_ARN_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\*|(role|user|group|policy|instance-profile|secret|parameter|key|alias|function|table|queue|topic|repository|domain|layer|stack|cluster)[/:]\*)$")
        .expect("valid regex")
});
static RE_ROOT_ARN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^arn:aws[\w-]*:iam::[^:]*:root$").expect("valid regex"));
static RE_ACCT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{12}$").expect("valid regex"));
static RE_ONLY_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^__IAC_U\d+__$").expect("valid regex"));
static RE_OIDC_PROVIDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"oidc-provider/(.+)$").expect("valid regex"));
static RE_REMOTE_ADMIN_ARN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^arn:aws[\w-]*:iam::aws:policy/(AdministratorAccess|IAMFullAccess)$")
        .expect("valid regex")
});
static RE_MANAGED_ARN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":iam::aws:policy/").expect("valid regex"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PolicyContextKind {
    Identity,
    Resource,
    Trust,
}

#[derive(Debug, Clone)]
struct PolicyPrincipal {
    ptype: String,
    ids: Vec<EvalValue>,
}

#[derive(Debug, Clone)]
struct PolicyCondition {
    test: String,
    variable: String,
    values: Vec<EvalValue>,
}

#[derive(Debug, Clone)]
struct PolicyStatement {
    sid: Option<String>,
    effect: String,
    actions: Vec<EvalValue>,
    not_actions: bool,
    resources: Vec<EvalValue>,
    not_resources: bool,
    principals: Option<Vec<PolicyPrincipal>>,
    conditions: Vec<PolicyCondition>,
    line: usize,
}

enum PolicySource {
    DataRef(ResourceRef),
    Statements(Vec<PolicyStatement>),
    Unread(String),
}

struct PolicyMeta {
    ri_idx: usize,
    line: usize,
    usage: String,
    kms_key_policy: bool,
}

struct StatementHit {
    check: &'static str,
    line: usize,
    detail: String,
}

struct DocUsage {
    contexts: BTreeSet<PolicyContextKind>,
    consumers: Vec<String>,
    kms: bool,
}

/// Registers coverage mappings for all AWS IAM / resource-policy types.
pub fn register_aws_iam_coverage(
    coverage: &mut BTreeMap<String, BTreeSet<&'static str>>,
    filter: &CheckFilter,
) {
    for &(ty, _) in IDENTITY_POLICY_ATTRS {
        register_coverage(coverage, ty, AWS_IAM_CHECKS, filter);
    }
    for &(ty, _) in RESOURCE_POLICY_ATTRS {
        if ty.ends_with("_policy") {
            register_coverage(coverage, ty, AWS_IAM_CHECKS, filter);
        }
    }
    for ty in [
        "aws_kms_key",
        "aws_iam_role",
        "aws_lambda_permission",
        "data.aws_iam_policy_document",
        "aws_iam_access_key",
        "aws_iam_user_login_profile",
    ] {
        register_coverage(coverage, ty, AWS_IAM_CHECKS, filter);
    }
    for &(ty, _) in MANAGED_POLICY_ATTRS {
        register_coverage(coverage, ty, AWS_IAM_CHECKS, filter);
    }
}

/// Runs all 7 AWS IAM and resource-policy checks across the Terraform model.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates identity, resource, trust, data doc, user, and remote-module IAM scans"
)]
pub fn run_aws_iam_rules(ctx: &mut RuleContext<'_>) {
    if !ctx.out.filter().any(AWS_IAM_CHECKS) {
        return;
    }

    let mut doc_usages: BTreeMap<usize, DocUsage> = BTreeMap::new();
    let mut unread: Vec<(usize, String, String)> = Vec::new();

    let mut link_doc = |model: &TfModel,
                        r: &ResourceRef,
                        kind: PolicyContextKind,
                        consumer: String,
                        is_kms: bool| {
        for target_idx in model.resolve_ref(r) {
            let entry = doc_usages.entry(target_idx).or_insert_with(|| DocUsage {
                contexts: BTreeSet::new(),
                consumers: Vec::new(),
                kms: false,
            });
            entry.contexts.insert(kind);
            if entry.consumers.len() < 3 && !entry.consumers.contains(&consumer) {
                entry.consumers.push(consumer.clone());
            }
            if is_kms {
                entry.kms = true;
            }
        }
    };

    // Identity policies
    for &(res_type, attr) in IDENTITY_POLICY_ATTRS {
        let ids: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
        for ri_idx in ids {
            inspect_policy_attr(
                ctx,
                ri_idx,
                attr,
                PolicyContextKind::Identity,
                false,
                &mut link_doc,
                &mut unread,
            );
        }
    }

    // Resource policies
    for &(res_type, attr) in RESOURCE_POLICY_ATTRS {
        let is_kms = res_type == "aws_kms_key";
        let ids: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
        for ri_idx in ids {
            inspect_policy_attr(
                ctx,
                ri_idx,
                attr,
                PolicyContextKind::Resource,
                is_kms,
                &mut link_doc,
                &mut unread,
            );
        }
    }

    // IAM roles: assume_role_policy + inline_policy blocks
    let role_ids: Vec<usize> = ctx.tf.instances_of("aws_iam_role").to_vec();
    for ri_idx in role_ids {
        inspect_policy_attr(
            ctx,
            ri_idx,
            "assume_role_policy",
            PolicyContextKind::Trust,
            false,
            &mut link_doc,
            &mut unread,
        );
        let view = ctx.tf.view_of(ri_idx);
        let addr = ctx
            .tf
            .resource_of(&ctx.tf.res_instances[ri_idx])
            .addr
            .clone();
        for inline in view.blocks("inline_policy", ctx.tf, &mut ctx.eval) {
            let Some(val) = inline.get("policy", ctx.tf, &mut ctx.eval) else {
                continue;
            };
            let line = inline.line_of("policy");
            match extract_policy_source(&val, line) {
                PolicySource::DataRef(r) => {
                    link_doc(
                        ctx.tf,
                        &r,
                        PolicyContextKind::Identity,
                        format!("{addr} (inline_policy)"),
                        false,
                    );
                }
                PolicySource::Statements(stmts) => {
                    let mut kinds = BTreeSet::new();
                    kinds.insert(PolicyContextKind::Identity);
                    eval_policy_statements(
                        ctx,
                        &stmts,
                        &kinds,
                        &PolicyMeta {
                            ri_idx,
                            line,
                            usage: "inline_policy".to_owned(),
                            kms_key_policy: false,
                        },
                    );
                }
                PolicySource::Unread(why) => {
                    unread.push((ri_idx, "inline_policy".to_owned(), why));
                }
            }
        }
    }

    // AWS managed policy attachments
    for &(res_type, attr) in MANAGED_POLICY_ATTRS {
        let ids: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
        for ri_idx in ids {
            check_managed_policy_arn(ctx, ri_idx, attr);
        }
    }

    // aws_lambda_permission
    let perm_ids: Vec<usize> = ctx.tf.instances_of("aws_lambda_permission").to_vec();
    for ri_idx in perm_ids {
        let view = ctx.tf.view_of(ri_idx);
        let principal = view.get("principal", ctx.tf, &mut ctx.eval);
        if let Some(p_str) = principal.as_ref().and_then(EvalValue::as_scalar_string) {
            if p_str == "*" {
                let ev = view.ev("principal", principal.as_ref(), ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("AWS-RES-01", ev).line(view.line_of("principal")),
                );
            } else if p_str.ends_with(".amazonaws.com")
                && !view.has("source_arn")
                && !view.has("source_account")
                && !view.has("principal_org_id")
            {
                let ev = view.ev("principal", principal.as_ref(), ctx.tf, &mut ctx.eval);
                ctx.out.tf(
                    ctx.tf,
                    ri_idx,
                    FindingDraft::new("AWS-RES-01", format!("{ev} without source_arn"))
                        .line(view.line_of("principal")),
                );
            }
        }
    }

    // data.aws_iam_policy_document
    let doc_ids: Vec<usize> = ctx.tf.instances_of("data.aws_iam_policy_document").to_vec();
    for ri_idx in doc_ids {
        let view = ctx.tf.view_of(ri_idx);
        let stmts = parse_policy_document_data(&view, ctx.tf, &mut ctx.eval);
        let usage = doc_usages.get(&ri_idx);
        let kinds = if let Some(u) = usage {
            u.contexts.clone()
        } else {
            infer_data_doc_contexts(&stmts)
        };
        let usage_text = usage.map_or_else(String::new, |u| {
            format!("used by {}", u.consumers.join(", "))
        });
        let line = ctx
            .tf
            .resource_of(&ctx.tf.res_instances[ri_idx])
            .range
            .start;
        eval_policy_statements(
            ctx,
            &stmts,
            &kinds,
            &PolicyMeta {
                ri_idx,
                line,
                usage: usage_text,
                kms_key_policy: usage.is_some_and(|u| u.kms),
            },
        );
    }

    // AWS-IAM-06: long-lived IAM users with direct permissions / keys / passwords
    for res_type in [
        "aws_iam_user_policy",
        "aws_iam_user_policy_attachment",
        "aws_iam_access_key",
        "aws_iam_user_login_profile",
    ] {
        let ids: Vec<usize> = ctx.tf.instances_of(res_type).to_vec();
        for ri_idx in ids {
            let evidence = match res_type {
                "aws_iam_access_key" => {
                    "access key created in Terraform (the secret lands in state)".to_owned()
                }
                "aws_iam_user_login_profile" => "console password created in Terraform".to_owned(),
                _ => {
                    let view = ctx.tf.view_of(ri_idx);
                    let user_ev = view.ev("user", None, ctx.tf, &mut ctx.eval);
                    format!("policy attached directly to a user ({user_ev})")
                }
            };
            ctx.out
                .tf(ctx.tf, ri_idx, FindingDraft::new("AWS-IAM-06", evidence));
        }
    }

    let attach_ids: Vec<usize> = ctx.tf.instances_of("aws_iam_policy_attachment").to_vec();
    for ri_idx in attach_ids {
        let view = ctx.tf.view_of(ri_idx);
        let users = view.get("users", ctx.tf, &mut ctx.eval);
        if users.as_ref().is_some_and(|v| !flatten_value(v).is_empty()) {
            let ev = view.ev("users", users.as_ref(), ctx.tf, &mut ctx.eval);
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "AWS-IAM-06",
                    format!("policy attached directly to users: {ev}"),
                )
                .line(view.line_of("users")),
            );
        }
    }

    // Remote module inputs passing AdministratorAccess / IAMFullAccess
    check_remote_module_admin_arns(ctx);

    for (ri_idx, attr, why) in unread {
        let res = ctx.tf.resource_of(&ctx.tf.res_instances[ri_idx]);
        let line = ctx.tf.view_of(ri_idx).line_of(&attr);
        ctx.unread_policies.push(UnreadPolicyEntry {
            file: res.file.clone(),
            line,
            resource: res.addr.clone(),
            instance: ctx.tf.instance_addr(ri_idx),
            why,
        });
    }
}

fn inspect_policy_attr<F>(
    ctx: &mut RuleContext<'_>,
    ri_idx: usize,
    attr: &str,
    kind: PolicyContextKind,
    is_kms: bool,
    link_doc: &mut F,
    unread: &mut Vec<(usize, String, String)>,
) where
    F: FnMut(&TfModel, &ResourceRef, PolicyContextKind, String, bool),
{
    let view = ctx.tf.view_of(ri_idx);
    let Some(val) = view.get(attr, ctx.tf, &mut ctx.eval) else {
        return;
    };
    let line = view.line_of(attr);
    let addr = ctx
        .tf
        .resource_of(&ctx.tf.res_instances[ri_idx])
        .addr
        .clone();
    match extract_policy_source(&val, line) {
        PolicySource::DataRef(r) => {
            link_doc(ctx.tf, &r, kind, format!("{addr} ({attr})"), is_kms);
        }
        PolicySource::Statements(stmts) => {
            let mut kinds = BTreeSet::new();
            kinds.insert(kind);
            eval_policy_statements(
                ctx,
                &stmts,
                &kinds,
                &PolicyMeta {
                    ri_idx,
                    line,
                    usage: String::new(),
                    kms_key_policy: is_kms,
                },
            );
        }
        PolicySource::Unread(why) => unread.push((ri_idx, attr.to_owned(), why)),
    }
}

fn infer_data_doc_contexts(stmts: &[PolicyStatement]) -> BTreeSet<PolicyContextKind> {
    let mut kinds = BTreeSet::new();
    let with_princ: Vec<&PolicyStatement> =
        stmts.iter().filter(|s| s.principals.is_some()).collect();
    if with_princ.is_empty() {
        kinds.insert(PolicyContextKind::Identity);
    } else if with_princ.iter().all(|s| {
        s.actions.iter().all(|a| {
            action_lower(a).is_some_and(|act| {
                act.starts_with("sts:assumerole")
                    || act.starts_with("sts:tagsession")
                    || act.starts_with("sts:setsourceidentity")
            })
        })
    }) {
        kinds.insert(PolicyContextKind::Trust);
    } else {
        kinds.insert(PolicyContextKind::Resource);
    }
    kinds
}

fn check_managed_policy_arn(ctx: &mut RuleContext<'_>, ri_idx: usize, attr: &str) {
    let view = ctx.tf.view_of(ri_idx);
    let Some(val) = view.get(attr, ctx.tf, &mut ctx.eval) else {
        return;
    };
    let ev = view.ev(attr, Some(&val), ctx.tf, &mut ctx.eval);
    let line = view.line_of(attr);
    for item in flatten_value(&val) {
        let Some(arn) = item.as_str_or_partial() else {
            continue;
        };
        if !RE_MANAGED_ARN.is_match(arn) {
            continue;
        }
        let policy_name = arn.rsplit('/').next().unwrap_or("");
        let lower = policy_name.to_lowercase();
        if lower == "administratoraccess" || lower == "iamfullaccess" {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "AWS-IAM-01",
                    format!("{ev}: AWS managed {policy_name} attached"),
                )
                .line(line),
            );
        } else if lower.ends_with("fullaccess") || lower == "poweruseraccess" {
            ctx.out.tf(
                ctx.tf,
                ri_idx,
                FindingDraft::new(
                    "AWS-IAM-04",
                    format!(
                        "{ev}: AWS managed {policy_name} (broad data or write access; not administrator-equivalent by its name)"
                    ),
                )
                .line(line)
                .unresolved(
                    "AWS managed policy: the tool cannot read its document; judge it by what it grants, never by its name",
                ),
            );
        }
    }
}

fn extract_policy_source(val: &EvalValue, line: usize) -> PolicySource {
    if let Some(r) = val.as_ref_val() {
        if r.addr.starts_with("data.aws_iam_policy_document.") {
            return PolicySource::DataRef(r.clone());
        }
        return PolicySource::Unread(format!("the policy comes from {}", r.text()));
    }
    if let Some(doc) = parse_json_doc(Some(val)) {
        return PolicySource::Statements(parse_json_statements(&doc, line));
    }
    if let Some(u) = val.as_unknown() {
        return PolicySource::Unread(format!("{}: {}", u.text, u.why));
    }
    PolicySource::Unread("the policy is not JSON".to_owned())
}

fn json_list(val: Option<&Value>) -> Vec<EvalValue> {
    match val {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr.iter().map(json_to_eval).collect(),
        Some(other) => vec![json_to_eval(other)],
    }
}

fn parse_json_statements(doc: &Value, line: usize) -> Vec<PolicyStatement> {
    let Some(obj) = doc.as_object() else {
        return Vec::new();
    };
    let raw_stmts: Vec<&Value> = match obj.get("Statement") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    };

    let mut out = Vec::new();
    for item in raw_stmts {
        let Some(stmt) = item.as_object() else {
            continue;
        };
        let principals = match stmt.get("Principal").or_else(|| stmt.get("NotPrincipal")) {
            Some(Value::String(s)) if s == "*" => Some(vec![PolicyPrincipal {
                ptype: "*".to_owned(),
                ids: vec![EvalValue::String("*".to_owned())],
            }]),
            Some(Value::Object(pmap)) => Some(
                pmap.iter()
                    .map(|(k, v)| PolicyPrincipal {
                        ptype: k.clone(),
                        ids: json_list(Some(v)),
                    })
                    .collect(),
            ),
            _ => None,
        };
        let mut conditions = Vec::new();
        if let Some(Value::Object(cmap)) = stmt.get("Condition") {
            for (test, vars) in cmap {
                if let Some(vmap) = vars.as_object() {
                    for (var_name, vals) in vmap {
                        conditions.push(PolicyCondition {
                            test: test.clone(),
                            variable: var_name.clone(),
                            values: json_list(Some(vals)),
                        });
                    }
                }
            }
        }
        out.push(PolicyStatement {
            sid: stmt.get("Sid").and_then(Value::as_str).map(str::to_owned),
            effect: stmt
                .get("Effect")
                .and_then(Value::as_str)
                .unwrap_or("Allow")
                .to_owned(),
            actions: json_list(stmt.get("Action").or_else(|| stmt.get("NotAction"))),
            not_actions: stmt.contains_key("NotAction"),
            resources: json_list(stmt.get("Resource").or_else(|| stmt.get("NotResource"))),
            not_resources: stmt.contains_key("NotResource"),
            principals,
            conditions,
            line,
        });
    }
    out
}

fn parse_policy_document_data(
    view: &BodyView<'_>,
    model: &TfModel,
    eval: &mut EvalState,
) -> Vec<PolicyStatement> {
    let mut out = Vec::new();
    for stmt in view.blocks("statement", model, eval) {
        let mut principals = Vec::new();
        for kind_blk in ["principals", "not_principals"] {
            for pb in stmt.blocks(kind_blk, model, eval) {
                let ptype = pb
                    .get("type", model, eval)
                    .and_then(|v| v.as_scalar_string())
                    .unwrap_or_else(|| "?".to_owned());
                let ids = pb
                    .get("identifiers", model, eval)
                    .map_or_else(Vec::new, |v| {
                        flatten_value(&v).into_iter().cloned().collect()
                    });
                principals.push(PolicyPrincipal { ptype, ids });
            }
        }
        let effect = stmt
            .get("effect", model, eval)
            .and_then(|v| v.as_scalar_string())
            .unwrap_or_else(|| {
                if stmt.has("effect") {
                    "?".to_owned()
                } else {
                    "Allow".to_owned()
                }
            });
        let actions = stmt
            .get("actions", model, eval)
            .or_else(|| stmt.get("not_actions", model, eval))
            .map_or_else(Vec::new, |v| {
                flatten_value(&v).into_iter().cloned().collect()
            });
        let resources = stmt
            .get("resources", model, eval)
            .or_else(|| stmt.get("not_resources", model, eval))
            .map_or_else(Vec::new, |v| {
                flatten_value(&v).into_iter().cloned().collect()
            });
        let conditions = stmt
            .blocks("condition", model, eval)
            .into_iter()
            .map(|cb| PolicyCondition {
                test: cb
                    .get("test", model, eval)
                    .and_then(|v| v.as_scalar_string())
                    .unwrap_or_else(|| "?".to_owned()),
                variable: cb
                    .get("variable", model, eval)
                    .and_then(|v| v.as_scalar_string())
                    .unwrap_or_else(|| "?".to_owned()),
                values: cb.get("values", model, eval).map_or_else(Vec::new, |v| {
                    flatten_value(&v).into_iter().cloned().collect()
                }),
            })
            .collect();
        out.push(PolicyStatement {
            sid: stmt
                .get("sid", model, eval)
                .and_then(|v| v.as_scalar_string()),
            effect,
            actions,
            not_actions: stmt.has("not_actions"),
            resources,
            not_resources: stmt.has("not_resources"),
            principals: if principals.is_empty() {
                None
            } else {
                Some(principals)
            },
            conditions,
            line: stmt.line,
        });
    }

    for extra_attr in [
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
    ] {
        let Some(val) = view.get(extra_attr, model, eval) else {
            continue;
        };
        let line = view.line_of(extra_attr);
        for item in flatten_value(&val) {
            if item.is_ref() {
                continue;
            }
            if let Some(doc) = parse_json_doc(Some(item)) {
                out.extend(parse_json_statements(&doc, line));
            }
        }
    }
    out
}

fn action_lower(val: &EvalValue) -> Option<String> {
    val.as_str_or_partial().map(str::to_lowercase)
}

fn glob_matches(pattern: &str, target: &str) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') {
        return pattern == target;
    }
    let mut regex_str = String::with_capacity(pattern.len() * 2 + 2);
    regex_str.push('^');
    for ch in pattern.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            '.' | '+' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                regex_str.push('\\');
                regex_str.push(ch);
            }
            other => regex_str.push(other),
        }
    }
    regex_str.push('$');
    Regex::new(&regex_str).is_ok_and(|re| re.is_match(target))
}

fn find_narrowing_condition(stmt: &PolicyStatement, allowed: &[&str]) -> Option<String> {
    for cond in &stmt.conditions {
        let var = cond.variable.to_lowercase();
        let matched = allowed.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix("*:") {
                var.contains(&format!(":{suffix}"))
            } else if pat.ends_with('/') {
                var.starts_with(pat)
            } else {
                var == *pat
            }
        });
        if !matched {
            continue;
        }
        let vals: Vec<&str> = cond
            .values
            .iter()
            .map(|v| v.as_str_or_partial().unwrap_or(""))
            .collect();
        if vals.is_empty() || !vals.iter().all(|v| *v == "*") {
            return Some(format!("{} {}", cond.test, cond.variable));
        }
    }
    None
}

fn is_data_or_write_action(action: &str) -> bool {
    if SAFE_WILDCARD_EXACT_ACTIONS
        .iter()
        .any(|safe| glob_matches(action, safe) && !action.contains('*'))
    {
        return false;
    }
    let Some((svc, verb)) = action.split_once(':') else {
        return false;
    };
    if svc.is_empty() || svc == "ssmmessages" || svc == "ec2messages" {
        return false;
    }
    if (verb.starts_with("scan") || verb.starts_with("query") || verb.starts_with("search"))
        && svc != "dynamodb"
    {
        return false;
    }
    if verb == "*" {
        return true;
    }
    if verb.starts_with("describe") || verb.starts_with("list") {
        return false;
    }
    if verb.starts_with("get") {
        return DATA_GET_SERVICES.contains(&svc)
            && (verb.contains('*')
                || RE_DATA_WRITE_VERB.is_match(verb)
                || svc == "s3"
                || svc == "dynamodb");
    }
    if verb.contains('*') {
        return !matches!(verb, "describe*" | "list*" | "get*");
    }
    RE_DATA_WRITE_VERB.is_match(verb) && !verb.starts_with("tag") && !verb.starts_with("untag")
}

fn classify_resources(resources: &[EvalValue]) -> (bool, bool) {
    let mut star = false;
    let mut wildcard_arn = false;
    for res in resources {
        let Some(s) = res.as_str_or_partial() else {
            continue;
        };
        if s == "*" {
            star = true;
        } else if s.starts_with("arn:") {
            let parts: Vec<&str> = s.split(':').collect();
            if parts.len() >= 6 {
                let tail = parts[5..].join(":");
                let is_wild = if parts[2] == "s3" {
                    tail == "*"
                } else {
                    RE_WILDCARD_ARN_SUFFIX.is_match(&tail)
                };
                if is_wild {
                    wildcard_arn = true;
                }
            }
        }
    }
    (star, wildcard_arn)
}

fn format_stmt(stmt: &PolicyStatement) -> String {
    let actions: Vec<&str> = stmt
        .actions
        .iter()
        .take(6)
        .map(|a| a.as_str_or_partial().unwrap_or("?"))
        .collect();
    let more_actions = if stmt.actions.len() > 6 {
        format!(", +{}", stmt.actions.len() - 6)
    } else {
        String::new()
    };
    let resources: Vec<String> = stmt
        .resources
        .iter()
        .take(2)
        .map(|r| {
            r.as_str_or_partial()
                .map(str::to_owned)
                .or_else(|| r.as_ref_val().map(ResourceRef::text))
                .unwrap_or_else(|| "?".to_owned())
        })
        .collect();
    let more_res = if stmt.resources.len() > 2 {
        ", \u{2026}"
    } else {
        ""
    };
    let sid_prefix = stmt
        .sid
        .as_deref()
        .map_or_else(String::new, |s| format!("Sid \"{s}\": "));
    let act_lbl = if stmt.not_actions {
        "NotAction"
    } else {
        "Action"
    };
    let res_lbl = if stmt.not_resources {
        "NotResource "
    } else {
        ""
    };
    format!(
        "{sid_prefix}{act_lbl} [{}{more_actions}] on {res_lbl}[{}{more_res}]",
        actions.join(", "),
        resources.join(", ")
    )
}

fn is_account_root_principal(val: &EvalValue) -> bool {
    if let Some(s) = val.as_str_or_partial() {
        return RE_ROOT_ARN.is_match(s)
            || RE_ACCT_ID.is_match(s)
            || RE_ONLY_PLACEHOLDER.is_match(s);
    }
    val.as_ref_val().is_some_and(|r| {
        let t = r.text();
        t.contains("caller_identity") || t.contains("account_id")
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates IAM-01..04 statement priority chain"
)]
fn eval_identity_statements(
    ctx: &mut RuleContext<'_>,
    stmts: &[&PolicyStatement],
    meta: &PolicyMeta,
) -> Vec<StatementHit> {
    let res = ctx.tf.resource_of(&ctx.tf.res_instances[meta.ri_idx]);
    let mut hits = Vec::new();
    for &stmt in stmts {
        if !stmt.effect.eq_ignore_ascii_case("allow") {
            continue;
        }
        let actions: Vec<String> = stmt.actions.iter().filter_map(action_lower).collect();
        let (star, wildcard_arn) = classify_resources(&stmt.resources);
        let star_res = star && !stmt.not_resources;

        if stmt.not_actions {
            hits.push(StatementHit {
                check: "AWS-IAM-02",
                line: stmt.line,
                detail: format!("Allow with NotAction: {}", format_stmt(stmt)),
            });
            continue;
        }

        let narrowing = find_narrowing_condition(stmt, NARROWING_IDENTITY_CONDS);
        let is_admin = actions.iter().any(|a| a == "*" || a == "iam:*");
        if star_res || wildcard_arn {
            if meta.kms_key_policy
                && let Some(ref princs) = stmt.principals
                && princs
                    .iter()
                    .all(|p| p.ids.iter().all(is_account_root_principal))
            {
                ctx.set_aside.push(SetAsideEntry {
                    check: "AWS-IAM-03".to_owned(),
                    file: res.file.clone(),
                    line: stmt.line,
                    resource: res.addr.clone(),
                    reason:
                        "key policy statement for the account root (standard default key policy)"
                            .to_owned(),
                });
                continue;
            }
            if let Some(cond) = narrowing {
                ctx.set_aside.push(SetAsideEntry {
                    check: "AWS-IAM-01..04".to_owned(),
                    file: res.file.clone(),
                    line: stmt.line,
                    resource: res.addr.clone(),
                    reason: format!("{}: narrowed by condition {cond}", format_stmt(stmt)),
                });
                continue;
            }
        }

        if is_admin && star_res {
            hits.push(StatementHit {
                check: "AWS-IAM-01",
                line: stmt.line,
                detail: format_stmt(stmt),
            });
            continue;
        }

        if actions.iter().any(|a| a == "*") {
            hits.push(StatementHit {
                check: "AWS-IAM-02",
                line: stmt.line,
                detail: format_stmt(stmt),
            });
            if !wildcard_arn {
                continue;
            }
        }

        if star_res || wildcard_arn {
            let matched_targets: Vec<&str> = PRIVESC_ACTIONS
                .iter()
                .copied()
                .filter(|target| actions.iter().any(|a| glob_matches(a, target)))
                .collect();
            if !matched_targets.is_empty() {
                let matched_actions: Vec<&String> = actions
                    .iter()
                    .filter(|a| PRIVESC_ACTIONS.iter().any(|target| glob_matches(a, target)))
                    .collect();
                let preview: Vec<&str> =
                    matched_actions.iter().take(4).map(|s| s.as_str()).collect();
                let includes_note = if matched_actions.iter().any(|a| a.contains('*')) {
                    let t_preview: Vec<&str> = matched_targets.iter().take(3).copied().collect();
                    format!(" (includes {})", t_preview.join(", "))
                } else {
                    String::new()
                };
                hits.push(StatementHit {
                    check: "AWS-IAM-03",
                    line: stmt.line,
                    detail: format!(
                        "{}: {}{includes_note}",
                        format_stmt(stmt),
                        preview.join(", ")
                    )
                    .trim()
                    .to_owned(),
                });
                if star_res {
                    let remaining_data: Vec<&str> = actions
                        .iter()
                        .filter(|a| !matched_actions.contains(a))
                        .filter(|a| is_data_or_write_action(a))
                        .take(5)
                        .map(String::as_str)
                        .collect();
                    if !remaining_data.is_empty() {
                        hits.push(StatementHit {
                            check: "AWS-IAM-04",
                            line: stmt.line,
                            detail: format!("{}: {}", format_stmt(stmt), remaining_data.join(", ")),
                        });
                    }
                }
                continue;
            }
        }

        if star_res {
            let data_actions: Vec<&str> = actions
                .iter()
                .filter(|a| is_data_or_write_action(a))
                .take(5)
                .map(String::as_str)
                .collect();
            if !data_actions.is_empty() {
                hits.push(StatementHit {
                    check: "AWS-IAM-04",
                    line: stmt.line,
                    detail: format!("{}: {}", format_stmt(stmt), data_actions.join(", ")),
                });
            }
        }
    }
    hits
}

#[expect(
    clippy::too_many_lines,
    reason = "evaluates trust policy principals and OIDC conditions"
)]
fn eval_trust_statements(
    ctx: &mut RuleContext<'_>,
    stmts: &[PolicyStatement],
    meta: &PolicyMeta,
) -> Vec<StatementHit> {
    let res = ctx.tf.resource_of(&ctx.tf.res_instances[meta.ri_idx]);
    let mut hits = Vec::new();
    for stmt in stmts {
        if !stmt.effect.eq_ignore_ascii_case("allow") {
            continue;
        }
        let Some(ref princs) = stmt.principals else {
            continue;
        };
        for p in princs {
            let ptype = p.ptype.to_lowercase();
            let id_strs: Vec<Option<String>> = p
                .ids
                .iter()
                .map(|id| {
                    id.as_str_or_partial()
                        .map(str::to_owned)
                        .or_else(|| id.as_ref_val().map(ResourceRef::text))
                })
                .collect();
            let has_star = id_strs.iter().any(|s| s.as_deref() == Some("*"));
            if (ptype == "*" || ptype == "aws") && has_star {
                if let Some(cond) = find_narrowing_condition(stmt, NARROWING_TRUST_CONDS) {
                    ctx.set_aside.push(SetAsideEntry {
                        check: "AWS-IAM-05".to_owned(),
                        file: res.file.clone(),
                        line: stmt.line,
                        resource: res.addr.clone(),
                        reason: format!("Principal * narrowed by {cond}"),
                    });
                } else {
                    let desc = if ptype == "*" {
                        "\"*\""
                    } else {
                        "{\"AWS\": \"*\"}"
                    };
                    hits.push(StatementHit {
                        check: "AWS-IAM-05",
                        line: stmt.line,
                        detail: format!("Principal {desc} without a narrowing condition"),
                    });
                }
            } else if ptype == "service" && has_star {
                hits.push(StatementHit {
                    check: "AWS-IAM-05",
                    line: stmt.line,
                    detail: "Principal {\"Service\": \"*\"}".to_owned(),
                });
            } else if ptype == "federated" {
                if stmt
                    .actions
                    .iter()
                    .filter_map(action_lower)
                    .any(|a| a == "sts:assumerolewithsaml")
                {
                    continue;
                }
                for id in &p.ids {
                    let Some(provider) = resolve_oidc_provider(id, ctx) else {
                        continue;
                    };
                    let key_suffix = if provider.contains("cognito-identity") {
                        ":aud"
                    } else {
                        ":sub"
                    };
                    let cond_vals: Vec<&str> = stmt
                        .conditions
                        .iter()
                        .filter(|c| c.variable.to_lowercase().ends_with(key_suffix))
                        .flat_map(|c| {
                            c.values
                                .iter()
                                .map(|v| v.as_str_or_partial().unwrap_or("?"))
                        })
                        .collect();
                    let unconstrained = cond_vals.is_empty()
                        || cond_vals
                            .iter()
                            .all(|v| *v == "*" || v.starts_with("repo:*") || *v == "repo:*:*");
                    if unconstrained {
                        let key_name = &key_suffix[1..];
                        let detail = if cond_vals.is_empty() {
                            format!("Federated {provider} without a condition on {key_name}")
                        } else {
                            format!(
                                "Federated {provider} with {key_name} = {}",
                                cond_vals.join(", ")
                            )
                        };
                        hits.push(StatementHit {
                            check: "AWS-IAM-05",
                            line: stmt.line,
                            detail,
                        });
                    }
                }
            }
        }
    }
    hits
}

fn resolve_oidc_provider(val: &EvalValue, ctx: &mut RuleContext<'_>) -> Option<String> {
    if let Some(s) = val.as_str_or_partial() {
        if let Some(caps) = RE_OIDC_PROVIDER.captures(s) {
            return Some(caps[1].to_owned());
        }
        if s.contains("token.actions.githubusercontent.com") {
            return Some("token.actions.githubusercontent.com".to_owned());
        }
        if s.contains("cognito-identity.amazonaws.com") {
            return Some("cognito-identity.amazonaws.com".to_owned());
        }
        if s.starts_with("arn:") && s.contains(":saml-provider/") {
            return None;
        }
        if has_placeholder(s) {
            return Some("an OIDC provider".to_owned());
        }
        return None;
    }
    if let Some(r) = val.as_ref_val() {
        if r.addr.starts_with("aws_iam_openid_connect_provider.") {
            let resolved = ctx.tf.resolve_ref(r);
            if let Some(&target_idx) = resolved.first()
                && let Some(url_val) = ctx.tf.view_of(target_idx).get("url", ctx.tf, &mut ctx.eval)
                && let Some(url) = url_val.as_str_or_partial()
            {
                return Some(url.strip_prefix("https://").unwrap_or(url).to_owned());
            }
            return Some("an OIDC provider".to_owned());
        }
        if r.addr.starts_with("aws_iam_saml_provider.") {
            return None;
        }
        return Some("an OIDC provider".to_owned());
    }
    None
}

fn eval_resource_policy_statements(
    ctx: &mut RuleContext<'_>,
    stmts: &[PolicyStatement],
    meta: &PolicyMeta,
) -> Vec<StatementHit> {
    let res = ctx.tf.resource_of(&ctx.tf.res_instances[meta.ri_idx]);
    let mut hits = Vec::new();
    for stmt in stmts {
        if !stmt.effect.eq_ignore_ascii_case("allow") {
            continue;
        }
        let is_public_principal = stmt.principals.as_ref().is_some_and(|princs| {
            princs.iter().any(|p| {
                (p.ptype == "*" || p.ptype.eq_ignore_ascii_case("aws"))
                    && p.ids.iter().any(|id| id.as_str_or_partial() == Some("*"))
            })
        });
        if !is_public_principal {
            continue;
        }
        if let Some(cond) = find_narrowing_condition(stmt, NARROWING_RESOURCE_CONDS) {
            ctx.set_aside.push(SetAsideEntry {
                check: "AWS-RES-01".to_owned(),
                file: res.file.clone(),
                line: stmt.line,
                resource: res.addr.clone(),
                reason: format!("Principal * limited by condition {cond}"),
            });
            continue;
        }
        hits.push(StatementHit {
            check: "AWS-RES-01",
            line: stmt.line,
            detail: format!("Principal \"*\" {}", format_stmt(stmt)),
        });
    }
    hits
}

fn eval_policy_statements(
    ctx: &mut RuleContext<'_>,
    stmts: &[PolicyStatement],
    kinds: &BTreeSet<PolicyContextKind>,
    meta: &PolicyMeta,
) {
    let mut hits = Vec::new();
    if kinds.contains(&PolicyContextKind::Trust) {
        hits.extend(eval_trust_statements(ctx, stmts, meta));
    }
    if kinds.contains(&PolicyContextKind::Resource) {
        hits.extend(eval_resource_policy_statements(ctx, stmts, meta));
    }
    if kinds.contains(&PolicyContextKind::Identity) || kinds.contains(&PolicyContextKind::Resource)
    {
        let filtered: Vec<&PolicyStatement> = stmts
            .iter()
            .filter(|s| {
                !(kinds.contains(&PolicyContextKind::Trust)
                    && s.actions.iter().all(|a| {
                        action_lower(a).is_some_and(|act| act.starts_with("sts:assumerole"))
                    }))
            })
            .collect();
        hits.extend(eval_identity_statements(ctx, &filtered, meta));
    }

    let mut grouped: IndexMap<&'static str, Vec<StatementHit>> = IndexMap::new();
    for hit in hits {
        grouped.entry(hit.check).or_default().push(hit);
    }
    for (check, list) in grouped {
        let first = &list[0];
        let extra = if list.len() > 1 {
            format!(
                " (+{} more statement{})",
                list.len() - 1,
                if list.len() > 2 { "s" } else { "" }
            )
        } else {
            String::new()
        };
        let usage_suffix = if meta.usage.is_empty() {
            String::new()
        } else {
            format!("; {}", meta.usage)
        };
        let line = if first.line > 0 {
            first.line
        } else {
            meta.line
        };
        let mut draft =
            FindingDraft::new(check, format!("{}{extra}{usage_suffix}", first.detail)).line(line);
        if check != "AWS-IAM-05" && check != "AWS-RES-01" {
            draft = draft.verify(
                "Read the whole statement: a Condition the tool doesn't know may still narrow it.",
            );
        }
        ctx.out.tf(ctx.tf, meta.ri_idx, draft);
    }
}

fn collect_literal_strings(expr: &Expr, out: &mut Vec<(String, usize)>) {
    match &expr.kind {
        ExprKind::Literal(LiteralValue::String(s)) => out.push((s.clone(), expr.range.start)),
        ExprKind::Template { parts, .. } => {
            for part in parts {
                match part {
                    TemplatePart::Literal(s) => out.push((s.clone(), expr.range.start)),
                    TemplatePart::Interpolation(sub) => collect_literal_strings(sub, out),
                }
            }
        }
        ExprKind::Tuple(items) => {
            for item in items {
                collect_literal_strings(item, out);
            }
        }
        ExprKind::Object(items) => {
            for item in items {
                collect_literal_strings(&item.val, out);
            }
        }
        ExprKind::Cond {
            then_expr,
            else_expr,
            ..
        } => {
            collect_literal_strings(then_expr, out);
            collect_literal_strings(else_expr, out);
        }
        ExprKind::Call { args, .. } => {
            for arg in args {
                collect_literal_strings(arg, out);
            }
        }
        _ => {}
    }
}

fn scan_remote_body(
    attrs: &[Attribute],
    blocks: &[Block],
    call_name: &str,
    call_file: &str,
    call_source: Option<&str>,
    ctx: &mut RuleContext<'_>,
) {
    for attr in attrs {
        let mut strings = Vec::new();
        collect_literal_strings(&attr.expr, &mut strings);
        for (text, line) in strings {
            if let Some(caps) = RE_REMOTE_ADMIN_ARN.captures(text.trim()) {
                let policy_name = &caps[1];
                let src_label = call_source.unwrap_or("remote source");
                ctx.out.add(
                    Finding {
                        check: "AWS-IAM-01",
                        file: call_file.to_owned(),
                        line,
                        resource: format!("module.{call_name}"),
                        status: FindingStatus::Confirmed,
                        evidence: format!(
                            "{} passes AWS managed {policy_name} into remote module \"{call_name}\" ({src_label})",
                            attr.name
                        ),
                        severity: Severity::Critical,
                        severity_override: false,
                        severity_note: None,
                        verify: Some(
                            "The module attaches it to the role or user it creates: check who can assume or use that identity (Not a finding when: a break-glass administrator role whose trust is restricted to named principals with MFA)."
                                .to_owned(),
                        ),
                        unresolved: None,
                        module: None,
                        title: "Administrator-equivalent permissions",
                        instances: Vec::new(),
                        more_instances: 0,
                    },
                    None,
                );
            }
        }
    }
    for blk in blocks {
        scan_remote_body(
            &blk.body.attrs,
            &blk.body.blocks,
            call_name,
            call_file,
            call_source,
            ctx,
        );
    }
}

fn check_remote_module_admin_arns(ctx: &mut RuleContext<'_>) {
    for dir in ctx.tf.dirs.values() {
        for call in &dir.calls {
            if !matches!(call.kind, ModuleCallKind::Remote) {
                continue;
            }
            scan_remote_body(
                &call.body.attrs,
                &call.body.blocks,
                &call.name,
                &call.file,
                call.source.as_deref(),
                ctx,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    use serde_json::Value;

    use crate::inventory::scan_workspace;
    use crate::rules::aws::run_aws_rules;
    use crate::rules::aws_iam::run_aws_iam_rules;
    use crate::rules::{CheckFilter, RuleContext};

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/fixtures")
    }

    fn golden_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../parity/iac/golden")
    }

    #[test]
    fn all_28_aws_rules_match_golden_findings_and_side_tables() {
        let ws = fixtures_dir();
        let scan = scan_workspace(Some("."), Some(ws.to_str().expect("utf8"))).expect("scan");
        let filter = CheckFilter::from_patterns(&["AWS".to_owned()]).expect("filter");
        let mut ctx = RuleContext::new(&scan.tf, &scan.k8s, filter);
        run_aws_rules(&mut ctx);
        run_aws_iam_rules(&mut ctx);

        let got_findings: Vec<Value> = ctx
            .out
            .into_sorted()
            .into_iter()
            .map(|f| f.to_json())
            .collect();

        let golden_raw =
            fs::read_to_string(golden_dir().join("check_all.json")).expect("read golden");
        let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");
        let want_findings: Vec<Value> = golden["structuredContent"]["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .filter(|f| f["check"].as_str().is_some_and(|c| c.starts_with("AWS-")))
            .cloned()
            .collect();

        let distinct_checks: BTreeSet<&str> = got_findings
            .iter()
            .filter_map(|f| f["check"].as_str())
            .collect();
        assert_eq!(distinct_checks.len(), 28, "all 28 AWS checks must fire");
        assert_eq!(got_findings, want_findings);

        let want_unread = golden["structuredContent"]["unread_policies"]
            .as_array()
            .expect("unread");
        let got_unread: Vec<Value> = ctx
            .unread_policies
            .iter()
            .map(|u| serde_json::to_value(u).expect("serialize"))
            .collect();
        assert_eq!(got_unread, *want_unread);

        let want_set_aside: Vec<Value> = golden["structuredContent"]["set_aside"]
            .as_array()
            .expect("set_aside")
            .iter()
            .filter(|s| s["check"].as_str().is_some_and(|c| c.starts_with("AWS-")))
            .cloned()
            .collect();
        let got_set_aside: Vec<Value> = ctx
            .set_aside
            .iter()
            .map(|s| serde_json::to_value(s).expect("serialize"))
            .collect();
        assert_eq!(got_set_aside, want_set_aside);

        // Negative checks: hardened/safe AWS fixtures emit zero findings
        for safe_res in [
            "aws_vpc.hardened",
            "aws_s3_bucket.hardened",
            "aws_lb_listener.http_redirect_safe",
            "aws_instance.hardened_imds",
            "aws_api_gateway_method.safe_options",
            "aws_kms_key.asymmetric_safe",
            "aws_network_acl.denied_nacl",
            "aws_iam_role.narrowed_trust",
        ] {
            assert!(
                !got_findings.iter().any(|f| f["resource"] == safe_res),
                "unexpected finding on safe resource {safe_res}"
            );
        }
    }
}

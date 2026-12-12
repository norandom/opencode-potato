resource "aws_s3_bucket" "public_and_bare" {
  bucket = "demo-public-bare"
  acl    = "public-read"
}

resource "aws_s3_bucket_acl" "grant_all" {
  bucket = aws_s3_bucket.hardened.id
  access_control_policy {
    grant {
      grantee {
        type = "Group"
        uri  = "http://acs.amazonaws.com/groups/global/AllUsers"
      }
      permission = "READ"
    }
  }
}

resource "aws_s3_bucket" "hardened" {
  bucket = "demo-hardened-bucket"
}

resource "aws_s3_bucket_public_access_block" "hardened" {
  bucket                  = aws_s3_bucket.hardened.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "partial_pab" {
  bucket            = "other-bucket"
  block_public_acls = true
  ignore_public_acls = false
}

resource "aws_s3_bucket_server_side_encryption_configuration" "hardened" {
  bucket = aws_s3_bucket.hardened.id
}

resource "aws_s3_bucket_versioning" "hardened" {
  bucket = aws_s3_bucket.hardened.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_logging" "hardened" {
  bucket        = aws_s3_bucket.hardened.id
  target_bucket = "logs-bucket"
  target_prefix = "log/"
}

resource "aws_db_instance" "public_db" {
  identifier          = "public-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_opensearch_domain" "public_search" {
  domain_name = "public-search"
}

resource "aws_mwaa_environment" "public_airflow" {
  name                  = "public-airflow"
  webserver_access_mode = "PUBLIC_ONLY"
}

resource "aws_db_snapshot" "public_snap" {
  db_instance_identifier = aws_db_instance.public_db.id
  db_snapshot_identifier = "snap1"
  shared_accounts        = ["all"]
}

resource "aws_ebs_volume" "unencrypted" {
  availability_zone = "us-east-1a"
  size              = 20
}

resource "aws_sqs_queue" "unencrypted" {
  name                      = "plain-queue"
  sqs_managed_sse_enabled   = false
}

resource "aws_sns_topic" "unencrypted" {
  name = "plain-topic"
}

resource "aws_kinesis_stream" "unencrypted" {
  name        = "plain-stream"
  shard_count = 1
}

resource "aws_elasticache_replication_group" "unencrypted" {
  replication_group_id       = "plain-redis"
  description                = "plain"
  at_rest_encryption_enabled = false
  transit_encryption_enabled = false
}

resource "aws_lb_listener" "http_plain" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/a/1"
  }
}

resource "aws_lb_listener" "http_redirect_safe" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "old_tls" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}

resource "aws_cloudfront_distribution" "http_allowed" {
  enabled = true
  default_cache_behavior {
    viewer_protocol_policy = "allow-all"
    target_origin_id       = "origin1"
  }
}

resource "aws_iam_policy" "admin_star" {
  name = "admin-star"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Admin"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_policy" "wildcard_scoped" {
  name = "wildcard-scoped"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "arn:aws:s3:::my-specific-bucket/*"
      }
    ]
  })
}

resource "aws_iam_policy" "privesc_and_data" {
  name = "privesc-and-data"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iam:PassRole", "s3:GetObject"]
        Resource = "*"
      },
      {
        Sid      = "NarrowedByCondition"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = "123456789012"
          }
        }
      }
    ]
  })
}

resource "aws_iam_policy" "from_file_json" {
  name   = "from-file-json"
  policy = file("${path.module}/policies/bad_policy.json")
}

resource "aws_iam_policy" "unread_not_json" {
  name   = "unread-not-json"
  policy = file("${path.module}/policies/not_json.txt")
}

data "aws_iam_policy_document" "open_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}

resource "aws_iam_role" "open_role" {
  name               = "open-role"
  assume_role_policy = data.aws_iam_policy_document.open_trust.json
}

resource "aws_iam_role" "narrowed_trust" {
  name = "narrowed-trust"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = "*" }
        Condition = {
          StringEquals = {
            "sts:ExternalId" = "secret-ext-id"
          }
        }
      }
    ]
  })
}

resource "aws_iam_role" "oidc_open" {
  name = "oidc-open"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRoleWithWebIdentity"
        Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "managed_admin" {
  role       = aws_iam_role.open_role.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "managed_power" {
  role       = aws_iam_role.open_role.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

resource "aws_s3_bucket_policy" "open_bucket_policy" {
  bucket = aws_s3_bucket.hardened.id
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::demo-hardened-bucket/*"
    }
  ]
}
EOF
}

resource "aws_lambda_permission" "open_service" {
  action        = "lambda:InvokeFunction"
  function_name = "my-fn"
  principal     = "s3.amazonaws.com"
}

resource "aws_kms_key" "root_default_policy" {
  description         = "key with default root policy"
  enable_key_rotation = false
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAM"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::123456789012:root" }
        Action    = "kms:*"
        Resource  = "*"
      }
    ]
  })
}

resource "aws_iam_access_key" "user_key" {
  user = "legacy-bot"
}

module "remote_admin" {
  source      = "terraform-aws-modules/iam/aws//modules/iam-assumable-role"
  version     = "5.0.0"
  role_name   = "remote-admin"
  policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
}

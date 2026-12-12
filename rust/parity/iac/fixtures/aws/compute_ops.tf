resource "aws_instance" "no_imds" {
  ami                         = "ami-12345678"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
}

resource "aws_instance" "hardened_imds" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
}

resource "aws_ecs_task_definition" "priv_task" {
  family = "priv-task"
  container_definitions = jsonencode([
    {
      name       = "app"
      image      = "nginx:1.25"
      privileged = true
    }
  ])
}

resource "aws_codebuild_project" "priv_build" {
  name = "priv-build"
  environment {
    privileged_mode = true
  }
}

resource "aws_eks_cluster" "open_eks" {
  name     = "open-eks"
  role_arn = "arn:aws:iam::123456789012:role/eks"
  vpc_config {
    subnet_ids             = ["subnet-1"]
    endpoint_public_access = true
  }
}

resource "aws_lambda_function_url" "open_url" {
  function_name      = "my-fn"
  authorization_type = "NONE"
}

resource "aws_api_gateway_method" "open_get" {
  rest_api_id   = "api1"
  resource_id   = "res1"
  http_method   = "GET"
  authorization = "NONE"
}

resource "aws_api_gateway_method" "safe_options" {
  rest_api_id   = "api1"
  resource_id   = "res1"
  http_method   = "OPTIONS"
  authorization = "NONE"
}

resource "aws_ecr_repository" "mutable_repo" {
  name = "mutable-repo"
}

resource "aws_cloudtrail" "weak_trail" {
  name                          = "weak-trail"
  s3_bucket_name                = "trail-bucket"
  is_multi_region_trail         = false
  enable_log_file_validation    = false
  enable_logging                = false
}

resource "aws_lb" "no_logs" {
  name               = "no-logs-alb"
  load_balancer_type = "application"
}

resource "aws_kms_key" "asymmetric_safe" {
  description              = "signing key"
  customer_master_key_spec = "RSA_2048"
  enable_key_rotation      = false
}

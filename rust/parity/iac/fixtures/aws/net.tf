resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}

resource "aws_vpc" "hardened" {
  cidr_block = "10.1.0.0/16"
}

resource "aws_default_security_group" "hardened_default" {
  vpc_id = aws_vpc.hardened.id
}

resource "aws_flow_log" "hardened_logs" {
  vpc_id       = aws_vpc.hardened.id
  traffic_type = "ALL"
}

resource "aws_default_security_group" "open_default" {
  vpc_id = "vpc-external-123"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "web_and_admin" {
  name   = "web-and-admin"
  vpc_id = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp_open" {
  type              = "ingress"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.web_and_admin.id
}

resource "aws_vpc_security_group_ingress_rule" "all_ipv6" {
  security_group_id = aws_security_group.web_and_admin.id
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
}

resource "aws_eks_node_group" "open_ssh" {
  cluster_name    = "demo"
  node_group_name = "ng1"
  node_role_arn   = "arn:aws:iam::123456789012:role/eks"
  subnet_ids      = ["subnet-1"]
  remote_access {
    ec2_ssh_key = "my-key"
  }
}

resource "aws_network_acl" "open_nacl" {
  vpc_id = aws_vpc.main.id

  ingress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
}

resource "aws_network_acl" "denied_nacl" {
  vpc_id = aws_vpc.main.id

  ingress {
    protocol   = "tcp"
    rule_no    = 50
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }

  ingress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
}

resource "aws_network_acl_rule" "allow_all" {
  network_acl_id = aws_network_acl.open_nacl.id
  rule_number    = 200
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
}

resource "aws_ecs_service" "public_svc" {
  name = "public-svc"
  network_configuration {
    subnets          = [aws_subnet.public.id]
    assign_public_ip = true
  }
}

variable "extra_cidrs" {
  default = ["10.0.0.0/8"]
}

variable "open_port" {
  default = 22
}

variable "disabled_count" {
  default = 0
}

variable "unknown_cidr" {}

locals {
  all_cidrs = concat(var.extra_cidrs, ["0.0.0.0/0"])
  dyn_ports = {
    ssh   = 22
    redis = 6379
  }
}

resource "aws_security_group" "dynamic_sg" {
  name = "dynamic-sg"

  dynamic "ingress" {
    for_each = local.dyn_ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = local.all_cidrs
    }
  }
}

resource "aws_security_group" "disabled_sg" {
  count = var.disabled_count
  name  = "disabled-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "unresolved_sg" {
  name = "unresolved-sg"

  ingress {
    from_port   = var.open_port
    to_port     = var.open_port
    protocol    = "tcp"
    cidr_blocks = [var.unknown_cidr]
  }
}

module "local_sg" {
  source    = "./modules/sg"
  for_each  = toset(["a", "b"])
  cidr_list = ["0.0.0.0/0"]
}

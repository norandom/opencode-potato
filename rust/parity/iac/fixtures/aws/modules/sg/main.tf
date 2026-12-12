variable "cidr_list" {
  type = list(string)
}

resource "aws_security_group" "mod_sg" {
  name = "mod-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.cidr_list
  }
}

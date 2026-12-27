# INTENTIONALLY VULNERABLE. Test data for QrypSol.
variable "admin_cidr" {
  type    = string
  default = "0.0.0.0/0"
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_security_group" "web" {
  name = "web"

  ingress {
    description = "HTTPS"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  instance_class      = "db.t4g.micro"
  username            = "app"
  password            = "Hq8Zt3Nw6Kc1Xv5J"
  publicly_accessible = true
  storage_encrypted   = false
}

# Decoy: private, encrypted and without a literal password.
resource "aws_db_instance" "reporting" {
  engine            = "postgres"
  instance_class    = "db.t4g.micro"
  username          = "app"
  password          = var.db_password
  storage_encrypted = true
}

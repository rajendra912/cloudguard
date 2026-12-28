variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "db_password" {
  type      = string
  sensitive = true
}

provider "aws" {
  region = var.aws_region
}

resource "aws_security_group" "private_app" {
  name = "private-app"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_s3_bucket" "private_assets" {
  bucket = "cloudguard-private-assets"
  acl    = "private"
}

resource "aws_ebs_volume" "encrypted_data" {
  availability_zone = "us-east-1a"
  size              = 100
  type              = "gp3"
  encrypted         = true
}

resource "aws_db_instance" "prod_db" {
  allocated_storage = 50
  engine            = "postgres"
  instance_class    = "db.t3.medium"
  password          = var.db_password
  storage_encrypted = true
}

resource "aws_instance" "dev_worker" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.medium"

  tags = {
    Name        = "dev-worker"
    Environment = "dev"
  }
}

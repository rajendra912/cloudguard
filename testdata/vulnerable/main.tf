provider "aws" {
  region     = "us-east-1"
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
}

resource "aws_security_group" "public_ssh" {
  name = "public-ssh"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public_assets" {
  bucket = "cloudguard-public-assets"
  acl    = "public-read"
}

resource "aws_ebs_volume" "legacy_data" {
  availability_zone = "us-east-1a"
  size              = 100
  type              = "gp2"
  encrypted         = false
}

resource "aws_instance" "dev_worker" {
  ami           = "ami-0c55b159cbfafe1f0"
  instance_type = "m5.2xlarge"

  tags = {
    Name        = "dev-worker"
    Environment = "dev"
  }
}

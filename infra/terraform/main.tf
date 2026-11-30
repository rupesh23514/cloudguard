# ---------------------------------------------------------------------------
# INTENTIONALLY INSECURE. For testing CloudGuard only.
# Use a dedicated sandbox account and run `terraform destroy` when done.
# ---------------------------------------------------------------------------

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  name = "cloudguard-e2e-${random_id.suffix.hex}"
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_vpc" "default" {
  default = true
}

# CG-S3-001: Block Public Access disabled on the bucket.
# CG-S3-003: versioning never enabled.
# (CG-S3-002 passes: S3 has applied SSE-S3 to new buckets by default since 2023.)
resource "aws_s3_bucket" "public" {
  bucket        = "${local.name}-public"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "public" {
  bucket = aws_s3_bucket.public.id

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

# CG-EC2-001: SSH open to the world. No instance uses it.
resource "aws_security_group" "open_ssh" {
  name        = "${local.name}-open-ssh"
  description = "CloudGuard e2e: SSH open to 0.0.0.0/0"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH from anywhere (intentionally insecure)"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# CG-EC2-002: unencrypted EBS volume (only if EBS encryption by default is
# off in this account and region; otherwise AWS encrypts it anyway).
# CG-COST-001: the volume is not attached to any instance.
resource "aws_ebs_volume" "unencrypted" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"
  encrypted         = false

  tags = {
    Name = "${local.name}-unencrypted"
  }
}

# CG-IAM-001: console user without MFA. The user has no permissions.
resource "aws_iam_user" "no_mfa" {
  name          = "${local.name}-no-mfa"
  force_destroy = true
}

resource "aws_iam_user_login_profile" "no_mfa" {
  user                    = aws_iam_user.no_mfa.name
  password_length         = 32
  password_reset_required = true
}

# CG-COST-001 (optional): idle Elastic IP.
resource "aws_eip" "idle" {
  count  = var.create_idle_eip ? 1 : 0
  domain = "vpc"

  tags = {
    Name = "${local.name}-idle"
  }
}

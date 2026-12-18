# Test cases of the bundled OpenGrep rules: "ruleid" lines must match, "ok" lines must not.
resource "aws_security_group" "open" {
  ingress {
    # ruleid: secreview.terraform.security-group-public-ingress
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    # ok: secreview.terraform.security-group-public-ingress
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_s3_bucket" "public" {
  # ruleid: secreview.terraform.s3-public-access
  acl = "public-read"
}

resource "aws_s3_bucket" "private" {
  # ok: secreview.terraform.s3-public-access
  acl = "private"
  block_public_acls = true
  block_public_policy = true
}

# ruleid: secreview.terraform.hardcoded-aws-key
access_key = "AKIAIOSFODNN7EXAMPLE"
# ok: secreview.terraform.hardcoded-aws-key
access_key = var.aws_access_key

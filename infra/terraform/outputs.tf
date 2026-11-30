# Consumed by scripts/verify_e2e.py to build the list of expected findings.

output "region" {
  value = var.region
}

output "public_bucket" {
  value = aws_s3_bucket.public.id
}

output "open_ssh_security_group" {
  value = aws_security_group.open_ssh.id
}

output "unencrypted_volume" {
  value = aws_ebs_volume.unencrypted.id
}

output "unencrypted_volume_encrypted" {
  description = "False unless EBS encryption by default overrode the setting."
  value       = aws_ebs_volume.unencrypted.encrypted
}

output "no_mfa_user" {
  value = aws_iam_user.no_mfa.name
}

output "idle_eip_allocation_id" {
  value = var.create_idle_eip ? aws_eip.idle[0].allocation_id : null
}

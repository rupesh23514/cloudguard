variable "region" {
  description = "Region for the test resources. Scan this same region."
  type        = string
  default     = "us-east-1"
}

variable "create_idle_eip" {
  description = "Create an unassociated Elastic IP (CG-COST-001). Idle public IPv4 addresses are billed hourly, so this is off by default."
  type        = bool
  default     = false
}

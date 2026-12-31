terraform {
  required_version = ">= 1.9.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  tenancy_ocid = var.tenancy_ocid
  region       = var.region
}

variable "tenancy_ocid" {
  description = "Tenancy OCID. Only needed for a real plan or apply."
  type        = string

  validation {
    condition     = startswith(var.tenancy_ocid, "ocid1.tenancy.")
    error_message = "the tenancy OCID must start with ocid1.tenancy."
  }
}

variable "region" {
  description = "Region identifier, for example ap-mumbai-1."
  type        = string
}

variable "compartment_id" {
  description = "Compartment the certificate lives in."
  type        = string

  validation {
    condition     = startswith(var.compartment_id, "ocid1.")
    error_message = "the compartment id must look like an OCID."
  }
}

variable "certificate_name" {
  description = "Name of the certificate."
  type        = string
  default     = "api-tls"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,40}$", var.certificate_name))
    error_message = "the certificate name is lower case letters, digits and dashes."
  }
}

variable "certificate_pem" {
  description = "Certificate body, supplied from the issuer and never committed."
  type        = string
  sensitive   = true
  default     = "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----"

  validation {
    condition     = startswith(var.certificate_pem, "-----BEGIN CERTIFICATE-----")
    error_message = "the certificate body is a PEM block."
  }
}

variable "private_key_pem" {
  description = "Private key for the certificate."
  type        = string
  sensitive   = true
  default     = "-----BEGIN PRIVATE KEY-----\nplaceholder\n-----END PRIVATE KEY-----"

  validation {
    condition     = startswith(var.private_key_pem, "-----BEGIN PRIVATE KEY-----")
    error_message = "the private key is a PEM block."
  }
}

variable "cert_chain_pem" {
  description = "Intermediate chain, so a client that does not already trust it can build the path."
  type        = string
  sensitive   = true
  default     = "-----BEGIN CERTIFICATE-----\nplaceholder-intermediate\n-----END CERTIFICATE-----"

  validation {
    condition     = length(trimspace(var.cert_chain_pem)) > 0
    error_message = "the chain is never empty, because a short chain is the finding CRT004."
  }
}

variable "renewal_interval" {
  description = "How often the certificate is renewed, as an ISO 8601 duration."
  type        = string
  default     = "P90D"

  validation {
    condition     = can(regex("^P[1-9][0-9]{0,2}D$", var.renewal_interval))
    error_message = "the renewal interval is P<n>D, between one and nine hundred and ninety-nine days."
  }
}

variable "advance_renewal_period" {
  description = "How long before expiry the renewal starts."
  type        = string
  default     = "P30D"

  validation {
    condition     = can(regex("^P[1-9][0-9]{0,2}D$", var.advance_renewal_period))
    error_message = "the advance period is P<n>D."
  }
}

locals {
  renewal_days = tonumber(trimsuffix(trimprefix(var.renewal_interval, "P"), "D"))
  advance_days = tonumber(trimsuffix(trimprefix(var.advance_renewal_period, "P"), "D"))
}

# The certificate the audit reads: a full chain and a renewal rule that starts
# before the expiry, which is the difference between CRT002 and a quiet renewal.
resource "oci_certificates_management_certificate" "this" {
  compartment_id = var.compartment_id
  name           = var.certificate_name
  description    = "Watched by the certificate renewal audit"

  certificate_config {
    config_type     = "IMPORTED"
    certificate_pem = var.certificate_pem
    private_key_pem = var.private_key_pem
    cert_chain_pem  = var.cert_chain_pem
  }

  certificate_rules {
    rule_type              = "CERTIFICATE_RENEWAL_RULE"
    renewal_interval       = var.renewal_interval
    advance_renewal_period = var.advance_renewal_period
  }

  lifecycle {
    precondition {
      condition     = local.advance_days < local.renewal_days
      error_message = "the advance period has to start before the renewal interval ends."
    }
  }

  freeform_tags = {
    managed_by = "certificates-renewal-audit"
  }
}

output "certificate_id" {
  description = "OCID of the certificate."
  value       = oci_certificates_management_certificate.this.id
}

output "certificate_name" {
  description = "Name in force."
  value       = oci_certificates_management_certificate.this.name
}

output "renewal_days" {
  description = "Renewal interval in days."
  value       = local.renewal_days
}

output "advance_days" {
  description = "Advance renewal period in days."
  value       = local.advance_days
}

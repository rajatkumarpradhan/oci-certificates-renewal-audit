# The provider is mocked, so the plan runs without credentials or a tenancy.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}

run "plans_a_certificate_with_a_renewal_rule" {
  command = plan

  assert {
    condition     = oci_certificates_management_certificate.this.name == "api-tls"
    error_message = "the certificate keeps the default name."
  }

  assert {
    condition     = output.renewal_days == 90
    error_message = "the default renewal interval is ninety days."
  }

  assert {
    condition     = output.advance_days == 30
    error_message = "the default advance period is thirty days."
  }

  assert {
    condition     = oci_certificates_management_certificate.this.certificate_rules[0].renewal_interval == "P90D"
    error_message = "the renewal rule carries the interval into the certificate."
  }
}

run "a_shorter_cycle_moves_the_numbers" {
  command = plan

  variables {
    renewal_interval       = "P60D"
    advance_renewal_period = "P7D"
  }

  assert {
    condition     = output.renewal_days == 60
    error_message = "the renewal interval is carried through."
  }

  assert {
    condition     = output.advance_days == 7
    error_message = "the advance period is carried through."
  }
}

run "a_certificate_name_with_capitals_is_refused" {
  command = plan

  variables {
    certificate_name = "Api-TLS"
  }

  expect_failures = [var.certificate_name]
}

run "a_certificate_body_that_is_not_pem_is_refused" {
  command = plan

  variables {
    certificate_pem = "not a certificate"
  }

  expect_failures = [var.certificate_pem]
}

run "a_private_key_that_is_not_pem_is_refused" {
  command = plan

  variables {
    private_key_pem = "secret"
  }

  expect_failures = [var.private_key_pem]
}

run "an_empty_chain_is_refused" {
  command = plan

  variables {
    cert_chain_pem = "  "
  }

  expect_failures = [var.cert_chain_pem]
}

run "a_renewal_interval_written_in_words_is_refused" {
  command = plan

  variables {
    renewal_interval = "90 days"
  }

  expect_failures = [var.renewal_interval]
}

run "an_advance_period_longer_than_the_renewal_is_refused" {
  command = plan

  variables {
    renewal_interval       = "P30D"
    advance_renewal_period = "P60D"
  }

  expect_failures = [oci_certificates_management_certificate.this]
}

run "a_compartment_that_is_not_an_ocid_is_refused" {
  command = plan

  variables {
    compartment_id = "pki"
  }

  expect_failures = [var.compartment_id]
}

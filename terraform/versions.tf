terraform {
  # OpenTofu, not Terraform: the state encryption block below is OpenTofu-only.
  required_version = ">= 1.13.0"

  required_providers {
    cloudflare = {
      source = "cloudflare/cloudflare"
      # v5 only. v4 and v5 have different resource schemas (v5 uses `rules = [...]`
      # attribute lists, not `rules { }` blocks). Bump the minor deliberately and
      # read the changelog; never jump to 6.x without checking the upgrade guide.
      version = "~> 5.29.0"
    }
  }

  # State lives in a Cloudflare R2 bucket, never in Git. R2 speaks the S3 API.
  # Supplied by environment variables (GitHub secrets/variables in CI):
  #   AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY  the R2 API token's keys
  #   AWS_ENDPOINT_URL_S3                        https://<account_id>.r2.cloudflarestorage.com
  backend "s3" {
    bucket = "cloudflare-waf-gitops-state"
    key    = "cloudflare-waf-gitops/terraform.tfstate"
    region = "auto"

    # R2 is not AWS: skip the AWS-only checks.
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_metadata_api_check     = true
    skip_s3_checksum            = true
    use_path_style              = true

    # No lock file: only CI applies, and the workflow runs one job at a time.
  }

  # The state is encrypted before it leaves the runner, so the file in R2 is
  # unreadable without the passphrase (GitHub secret TOFU_STATE_PASSPHRASE,
  # passed as TF_VAR_state_passphrase). Lose the passphrase and the state is
  # unrecoverable; keep a copy in your password manager.
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}

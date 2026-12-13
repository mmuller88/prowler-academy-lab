# Remediation change set

Three findings from the 2026-12-13 full scan of AWS account `951042686288` (Prowler provider `30d8b008-bb9d-4898-8981-af1590a4c56e`, scan `01a26fb9-1a19-7466-9fe8-c49c7ad029eb`, `is_partial: false`). Each fix is a different kind of change. Compliance scores are not claimed from the partial re-check. The next full scan is `01a26fc8-3015-76b7-af3c-3e0d06611f16`.

## 1. AWS CLI: turn on default EBS encryption in us-east-1

Check `ec2_ebs_default_encryption`. Before the change, the latest finding was FAIL.

- Finding UID: `prowler-aws-ec2_ebs_default_encryption-951042686288-us-east-1-951042686288`
- Resource UID: `arn:aws:ec2:us-east-1:951042686288:volume`
- Status extended: `EBS Default Encryption is not activated.`
- First seen: `2026-08-26T14:51:48Z`

```bash
aws ec2 get-ebs-encryption-by-default --region us-east-1
# EbsEncryptionByDefault: False

aws ec2 enable-ebs-encryption-by-default --region us-east-1
# EbsEncryptionByDefault: True
```

Blast radius: this is account-and-region scoped, and only us-east-1 was changed. New EBS volumes created in us-east-1 are encrypted with the account default key. Volumes that already exist stay as they are. A later stack update that replaces a volume would create the replacement encrypted. Other regions were not changed, so a finding in another region would still fail.

Re-check (partial scan):

- Tool: `prowler_trigger_scan` with `resource_uids: ["arn:aws:ec2:us-east-1:951042686288:volume"]`
- Scan ID: `01a26fc6-839b-7efa-b58a-256b6409f980`
- `prowler_get_scan`: `state: completed`, `is_partial: true`, `duration: 15`, `unique_resource_count: 1`, `completed_at: 2026-12-13T14:20:26Z`
- After: `prowler_search_security_findings` on that check and region returns PASS, status extended `EBS Default Encryption is activated.`

## 2. Terraform / IaC: block public access on a bucket

The live HDI stacks were not edited and not deployed. The change is the OpenTofu/Terraform snippet in `capstone/iac/`. `prowler iac` (Prowler 5.48, Trivy) scanned each directory.

Diff (`capstone/iac/before/main.tf` to `capstone/iac/after/main.tf`):

```diff
 resource "aws_s3_bucket" "cloudsmiths_assets" {
   bucket = "cloudsmiths-capstone-assets"
   tags = {
     environment = "dev"
     owner       = "platform-team"
   }
 }
+
+resource "aws_s3_bucket_public_access_block" "cloudsmiths_assets" {
+  bucket = aws_s3_bucket.cloudsmiths_assets.id
+  block_public_acls       = true
+  block_public_policy     = true
+  ignore_public_acls      = true
+  restrict_public_buckets = true
+}
```

Before (`prowler iac --scan-path capstone/iac/before`): FAIL on AWS-0086, AWS-0087, AWS-0091, AWS-0093, and AWS-0094, including `No public access block so not blocking public acls` and `Bucket does not have a corresponding public access block.`

After (`prowler iac --scan-path capstone/iac/after`): those five checks are PASS (`No issues found`). Logging (AWS-0089), versioning (AWS-0090), and customer-managed-key encryption (AWS-0132) stay FAIL, because this diff does not touch them.

## 3. Prowler tuning: unused access-key window

Check `iam_user_accesskey_unused`. The default `max_unused_access_keys_days` is 45. On 2026-12-13 the user `prowler` had two active keys, unused for 137 days and 565 days. Key 2 is the break-glass key for that scanner user and is reviewed on a 180-day cadence. Key 1 is still too old to accept.

`capstone/prowler/config.yaml`:

```yaml
aws:
  max_unused_access_keys_days: 180
```

The check emits a FAIL row for each key over the threshold. It emits a PASS row for the user only when every key is inside the window. So a key that drops under the threshold disappears from the FAIL list instead of getting its own PASS row.

Before, `prowler aws --checks iam_user_accesskey_unused` (default config):

- FAIL `prowler/AccessKey1`: not used in the last 45 days (565 days).
- FAIL `prowler/AccessKey2`: not used in the last 45 days (137 days).

After, the same command with `--config-file capstone/prowler/config.yaml`:

- FAIL `prowler/AccessKey1`: not used in the last 180 days (565 days).
- `prowler/AccessKey2` is no longer a finding (137 is not greater than 180).
- PASS `prowler-scan-user`: does not have unused access keys for 180 days.
- Scan summary: 1 failed, 2 passed.

Key 1 stays FAIL on purpose. Rotating it is on the 30-day roadmap in the posture report.

The same check also has a severity override in `capstone/prowler/custom-checks-metadata.yaml`. Default metadata rates `iam_user_accesskey_unused` as medium. The file sets `Severity: high` for that check only.

```yaml
CustomChecksMetadata:
  aws:
    Checks:
      iam_user_accesskey_unused:
        Severity: high
```

Before, `prowler aws --checks iam_user_accesskey_unused` wrote every row as medium.

After, `prowler aws --checks iam_user_accesskey_unused --custom-checks-metadata-file capstone/prowler/custom-checks-metadata.yaml` wrote every row as high. The service table showed High 2 and Medium 0 for the two FAIL rows (both keys are over the default 45-day window in that run). PASS rows for users with no unused key were high as well. The override changes how the finding is ranked. It does not close the finding. The 180-day threshold above is what drops the break-glass key out of the FAIL list.

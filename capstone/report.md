# Cloudsmiths posture and compliance report

Account in scope: AWS `951042686288`, Prowler provider `30d8b008-bb9d-4898-8981-af1590a4c56e`. The latest full scan is `01a26fc8-3015-76b7-af3c-3e0d06611f16` (`is_partial: false`, completed `2026-12-13T14:27:53Z`, duration 353 seconds, 592 resources). It ran after the mutelist upload and after default EBS encryption was turned on in us-east-1. The pre-change full scan the same day is `01a26fb9-1a19-7466-9fe8-c49c7ad029eb` (completed `2026-12-13T14:11:28Z`). The previous full scan before today is `01a188b2-0aac-74c8-bbfb-284c03476111`, completed `2026-10-29T17:31:27Z`. Raw tool output is in `capstone/evidence/`.

Scored pass rate in this report means requirements passed divided by requirements passed plus requirements failed. Manual requirements are excluded from that rate. Prowler's compliance overview returns those counts and does not return a separate score field (`prowler_get_compliance_overview`).

## Executive summary

Three risks. First, the latest full scan still has 3 critical and 219 high failing findings (`prowler_get_findings_overview`, severity filtered to FAIL, after scan `01a26fc8-3015-76b7-af3c-3e0d06611f16`). Second, SOC 2 is the weakest of the four requested frameworks: 4 requirements passed and 23 failed, a scored pass rate of 14.8 percent. Third, the last successful Attack Paths graph, from 29 October, still shows anonymous S3 access, wildcard IAM actions, internet-facing load balancers, and two privilege-escalation paths through Batch and CloudFormation. The graph could not be rebuilt on 13 December because the Attack Paths database failed to start a transaction.

Three wins. Default EBS encryption is now on in us-east-1, and a partial re-check flipped that finding to PASS the same afternoon. The mutelist was rewritten from one undocumented entry to eight rules that each name an owner, a rationale, a compensating control, and an expiration of 2027-03-13, and it was uploaded to the tenant. A small Terraform change for a public access block was proven with `prowler iac`: five checks moved from FAIL to PASS without deploying the HDI stacks.

Three asks. Rotate access key 1 on the IAM user `prowler`. It has been unused for 565 days and is still FAIL after the 180-day tuning. Fund Security Hub and an IAM Access Analyzer in us-east-1. That is the one region the new mutelist does not hide. Accept 13 March 2027 as the board date when every mute in this pack expires and must be renewed or deleted.

The fail count did not improve against 29 October. That scan had 692 fails. The 14:11 UTC scan on 13 December had 770. The 14:27 UTC scan, after the mutelist applied, has 743 fails and 31 muted (`prowler_get_findings_overview`, same provider filter). The drop from 770 to 743 is 27 findings, the same count the CLI mutelist run marked muted. One finding changed to pass (`pass_changed: 1`), which is the EBS encryption re-check. Do not read the lower fail count as 27 remediations. Total findings stayed 1,801. Against October, fails are still up by 51, and total findings are up by 145 (1,656 to 1,801).

## How each figure was collected

Every number below comes from a Prowler Cloud read against provider `30d8b008-bb9d-4898-8981-af1590a4c56e` or from a local Prowler 5.48 command. The calls match these tools:

- `prowler_search_providers` for the account inventory.
- `prowler_get_scan` and `prowler_list_scans` (`is_partial: false`, `state: completed`) for scan age.
- `prowler_get_findings_overview` for pass, fail, muted, and severity.
- `prowler_list_finding_groups` for the largest failing checks.
- `prowler_get_resources_overview` for the service breakdown.
- `prowler_get_compliance_overview` with `scan_id` for CIS, ISO 27001, PCI-DSS, and SOC 2.
- `prowler_list_attack_paths_scans` and `prowler_list_attack_paths_queries` for paths. `prowler_run_attack_paths_query` was called and returned HTTP 500.
- `prowler_trigger_scan` for the full scans and for the partial re-check.
- `prowler_set_mutelist` for the uploaded YAML.

No Exploitability issue list is included. That section is optional and is not in the automated review.

## Provider inventory

This submission covers one provider. `prowler_search_providers` with UID `951042686288` returns a single AWS provider, id `30d8b008-bb9d-4898-8981-af1590a4c56e`, connection true, alias `4b58a3e1-8b2d-41a0-b106-302193f2c82c;Cypress Test Company`. There is no Azure, GCP, Kubernetes, or Microsoft 365 provider in this snapshot. Those clouds are out of scope for the figures below.

What the AWS provider scans: the 13 December full scan walked 592 resources in about six minutes, the same shape as the 29 October scan (592 resources, 355 seconds). `prowler_get_resources_overview` returns 36 services that currently have findings. The services with the most failing findings are the ones called out in the groups below: CloudWatch log groups, IAM roles, Security Hub, and Amazon Bedrock. The account also contains application stacks (CDK bootstrap buckets, Container Insights log groups, and lab buckets named `test-public-bucket-*`). Those names show up because the findings name them, not because this report inventories every product.

A partial scan does not replace this inventory. The re-check `01a26fc6-839b-7efa-b58a-256b6409f980` touched 1 resource and is excluded from the "last full scan" age.

## Findings by severity

`prowler_get_findings_overview` for this provider, after the 14:27 UTC full scan:

| Status | 14:11 UTC scan | 14:27 UTC scan |
| --- | ---: | ---: |
| Fail | 770 | 743 |
| Pass | 1,008 | 1,008 |
| Muted | 4 | 31 |
| Total | 1,801 | 1,801 |

Muted rose by 27 and fails fell by 27. That is the new mutelist taking effect on a full scan, which is when an advanced mutelist applies. The CLI run of the same file muted 27 rows, including 16 `accessanalyzer_enabled` regions, and left us-east-1 visible. `pass_changed` on the 14:27 overview is 1. Pass total stayed 1,008 because one previously passing row was muted at the same time the EBS finding moved to pass.

Failing findings by severity after the 14:27 scan, same tool with status FAIL:

| Severity | Failing findings |
| --- | ---: |
| Critical | 3 |
| High | 219 |
| Medium | 380 |
| Low | 141 |

3 + 219 + 380 + 141 = 743, which matches the fail total. Before the mutelist, the 14:11 scan had 4 critical and 221 high. A severity call that does not filter to FAIL mixes passes and fails (critical 149, high 735 on the 14:11 snapshot) and is not the open-risk table.

Against 29 October the overview was 692 fail, 942 pass, 4 muted, 1,656 total. Fails on 14:27 are 51 higher than October. Passes are 66 higher. The October scan is 45 days older, so this is a scan-to-scan delta, not a seven-day delta. `prowler_list_scans` shows several full scans on 19 October as well, all around 580 to 590 resources, so the account size has been stable. The December increase is new checks and new finding rows, not a sudden fleet.

Largest failing groups from `prowler_list_finding_groups` (latest, this provider), by `resources_fail`:

- 54 high, `cloudwatch_log_group_data_protection_policy_configured`.
- 54 medium, `cloudwatch_log_group_kms_encryption_enabled`.
- 21 high, `iam_role_cross_service_confused_deputy_prevention`.
- 17 high, `securityhub_enabled`, and 17 high, `securityhub_delegated_admin_enabled_all_regions`.
- 17 medium, `bedrock_guardrails_configured`, and 17 medium, `bedrock_model_invocation_logging_enabled`.

CloudWatch dominates the volume. Security Hub and Bedrock fail once per region the scan touched, which is why those checks show 17.

## Compliance

`prowler_get_compliance_overview` on scan `01a26fb9-1a19-7466-9fe8-c49c7ad029eb` returned 50 framework rows. The four requested frameworks:

Counts below are from the 14:27 UTC full scan `01a26fc8-3015-76b7-af3c-3e0d06611f16`. The 14:11 scan, before the mutelist applied, is in parentheses when it differs.

| Framework | Passed | Failed | Manual | Total | Scored pass rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| CIS 7.0 (`cis_7.0_aws`) | 35 (was 34) | 35 (was 36) | 24 | 94 | 50.0% (was 48.6%) |
| ISO 27001:2022 (`iso27001_2022_aws`) | 10 (was 9) | 27 (was 28) | 55 | 92 | 27.0% (was 24.3%) |
| PCI-DSS 4.0 (`pci_4.0_aws`) | 1,194 (was 1,171) | 313 (was 336) | 172 | 1,679 | 79.2% (was 77.7%) |
| SOC 2 (`soc2_aws`) | 4 (was 3) | 23 (was 24) | 0 | 27 | 14.8% (was 11.1%) |

ISO 27001:2022 has more manual requirements (55) than automated ones. The 24.3 percent rate is only the automated slice. PCI-DSS 4.0 looks healthier because the framework row counts many individual checks. 336 automated failures is still a large backlog. SOC 2 has no manual cushion: 24 of 27 automated requirements fail.

Compared with 29 October, before today's mutelist, ISO 27001:2022, PCI-DSS 4.0, and SOC 2 had not moved (same passed and failed counts on the 14:11 scan as on 29 October). CIS 7.0 is not a clean comparison across months. On 29 October the row was 31 passed, 35 failed, 4 manual, 70 total (scored pass rate 47.0 percent). By 14:11 on 13 December the catalog itself was larger: 34 passed, 36 failed, 24 manual, 94 total (48.6 percent).

The further move at 14:27 is a full scan, so it is allowed to change compliance, and it did. PCI-DSS failed requirements fell by 23, ISO by 1, SOC 2 by 1, CIS by 1. The same scan muted 27 findings. Muting a finding removes it from the fail set the framework counts. The PCI jump from 77.7 percent to 79.2 percent is therefore mostly hidden failures, not closed ones. The one `pass_changed` finding is the honest remediation in this window: EBS default encryption in us-east-1. Quote 14:27 rates only with that sentence attached.

There is no custom compliance framework on this provider. The overview rows are Prowler's published frameworks. A custom pack was not created for this submission, so there is no custom score to cite.

The partial re-check `01a26fc6-839b-7efa-b58a-256b6409f980` (`is_partial: true`) does not move these scores. The rates in the table are from the full scan that finished at 14:27 UTC.

Failed requirements worth naming, from the compliance requirement listing for this scan, are the IAM hygiene items CIS still flags: MFA for console users, credentials unused for 45 days, and access keys rotated within 90 days. Those line up with the access-key finding that is still FAIL for key 1. PCI's failed rows in the same listing are logging gaps (API Gateway access logs, DMS task events, DocumentDB audit logs). They match the CloudWatch and logging theme in the finding groups.

## Attack paths

The Attack Paths scan that belongs to the 13 December full scan is `01a26fb9-1a2a-7a71-9251-b8a49fda774f`. `prowler_list_attack_paths_scans` shows `state: failed`. The task error is a Neo4j `TransactionStartFailed`: the graph database needed a restart, on both the ingest side and the sink side. `prowler_run_attack_paths_query` against the previous completed graph (`01a188b2-0abe-7823-913f-8ad9e089ddf9`, completed 2026-10-29) returned HTTP 500 the same day. So this report cannot list live path nodes from 13 December.

What is available is `prowler_list_attack_paths_queries` on that 29 October graph. Each query carries a cached `result_summary`. Five queries that matter to the business had `has_data: true`:

1. S3 buckets with anonymous access (`aws-s3-anonymous-access-buckets`). Someone on the internet can read or write a bucket without an account. That is a data-loss and data-leak path, and it matches the lab buckets that are public on purpose (`test-public-bucket-1760809155` and `prowler-cyquins-scan-templates-951042686288`). Those two are muted. Any other anonymous bucket is not.
2. IAM statements that allow all actions (`aws-iam-statements-allow-all-actions`). A policy with `Action: *` turns a stolen credential into control of the account. Combined with the 565-day unused key, this is the shortest path from a leaked key to everything else.
3. Internet-exposed ALB and NLB load balancers (`aws-elbv2-internet-exposed`). A listener on the internet is the front door. If the target is an admin console or a debug port, the exposure is the incident.
4. AWS Batch job submission with a privileged role (`aws-batch-privesc-passrole-submit-job`). A principal who can pass a role and submit a job can run commands as that role. That is privilege escalation, not a misconfiguration of a single setting.
5. CloudFormation stack creation with a privileged role (`aws-cloudformation-privesc-passrole-create-stack`). The same pattern, through a template: the passed role builds whatever the template asks for, including new IAM users.

These five are the top paths for the executive pack. They are dated 29 October 2026. They are not a fresh graph. The 90-day plan includes rebuilding Attack Paths once the database is healthy, and not making roadmap decisions that depend on path counts we could not re-query.

## AI workloads

The account has Amazon Bedrock findings, so a short AI section belongs here. `prowler_list_finding_groups` shows `bedrock_guardrails_configured` and `bedrock_model_invocation_logging_enabled` failing in 17 regions each, both medium. A category sample of `gen-ai` findings came back failing. In business terms: model calls are not being logged in those regions, and there is no guardrail in the region to constrain what the model will do. That is an audit gap (no record of prompts and answers) and a safety gap (no filter in front of the model). It is not evidence that a model was abused. The 60-day plan is to turn logging on in us-east-1 first, then add one guardrail, and only then decide whether the other regions should be disallowed instead of fixed.

## Time to remediate

Prowler does not return a closed-finding timestamp that can be averaged into a true mean time to remediate for this tenant. Finding groups expose `first_seen_at`. Across 137 failing groups that field is about 104 days old on average, and the oldest are 108 days, which is the day the provider was first scanned (26 August 2026), not the day the resource became insecure.

One closed loop can be timed. `ec2_ebs_default_encryption` in us-east-1 was first seen `2026-08-26T14:51:48Z` and was PASS on the partial scan that completed `2026-12-13T14:20:26Z`. That is 109 days from first observation to fix. Use 109 days as the sample, and do not quote a portfolio MTTR until findings carry a resolved time.

## Roadmap

### 30 days

Rotate access key 1 on user `prowler` and disable it. The tuning to 180 days was deliberate and left this key FAIL. Enable IAM Access Analyzer in us-east-1 only. The mutelist already hides the other regions and expires 2027-03-13. Turn Security Hub on in us-east-1 with one standard, because both Security Hub checks fail in every scanned region. Confirm the two intentionally public buckets are still the only anonymous buckets, and block public access on anything else. Re-read the partial-scan PASS for EBS encryption into the ticket so it does not get reverted by a later console change.

### 60 days

Put a retention policy and, where the log group holds customer data, a KMS key on the CloudWatch groups that are not Container Insights. The Container Insights performance group stays muted until 2027-03-13. Fix confused-deputy trust policies on the 21 IAM roles that fail `iam_role_cross_service_confused_deputy_prevention`. Enable Bedrock invocation logging in us-east-1. Run one full scan after this batch and cite that scan, not a partial re-check, if the CIS or PCI rate is presented as improved.

### 90 days

Rebuild Attack Paths and replace the 29 October path list. Add one Bedrock guardrail in the regions that actually invoke models, and exclude the other regions from the scan if they have no AI workload. Review all eight mute rules on or before 2027-03-13. Delete any rule whose lab bucket no longer exists. Decide whether SOC 2's 23 failing requirements on the latest full scan get a funded program or an explicit "not in scope for this account" statement from the business. A custom compliance framework is still not configured. If the board wants a Cloudsmiths-specific score, that work starts here, after the SOC 2 gap list is agreed.

## What this report does not claim

The EBS PASS comes from partial scan `01a26fc6-839b-7efa-b58a-256b6409f980` (`is_partial: true`). That scan does not change the compliance table. The IaC PASS comes from `prowler iac` on a local directory and was not applied to account `951042686288`. The access-key change is a Prowler config threshold, not a key rotation. Attack path sentences are from the 29 October query catalog, not from a graph query on 13 December. No other customer's provider in the Cyquins tenant is included.

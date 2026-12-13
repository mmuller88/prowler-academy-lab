# Intentionally missing a public access block so Prowler IaC reports FAIL.
resource "aws_s3_bucket" "cloudsmiths_assets" {
  bucket = "cloudsmiths-capstone-assets"

  tags = {
    environment = "dev"
    owner       = "platform-team"
  }
}

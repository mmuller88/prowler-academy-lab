resource "aws_s3_bucket" "cloudsmiths_assets" {
  bucket = "cloudsmiths-capstone-assets"

  tags = {
    environment = "dev"
    owner       = "platform-team"
  }
}

resource "aws_s3_bucket_public_access_block" "cloudsmiths_assets" {
  bucket = aws_s3_bucket.cloudsmiths_assets.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

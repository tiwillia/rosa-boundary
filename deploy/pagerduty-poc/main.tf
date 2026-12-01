terraform {
  required_providers {
    # Public Terraform Registry; AWS uses the same version range as Boundary regional.
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.41.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.8"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
}

variable "region" { type = string }
variable "account_id" { type = string }
variable "efs_id" { type = string }
variable "audit_bucket" { type = string }
variable "service_id" { type = string }
variable "mock_alerts" { type = any }

variable "prefix" {
  type = string
  validation {
    condition     = can(regex("^eph-[a-z0-9-]+-pd-poc$", var.prefix)) && length(var.prefix) <= 44
    error_message = "Use a distinct ephemeral prefix, eph-...-pd-poc."
  }
}

variable "cluster_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9]{32}$", var.cluster_id))
    error_message = "Use a 32-character synthetic cluster identifier."
  }
}

data "aws_partition" "current" {}

locals {
  source       = "dev.pagerduty.mock"
  arn          = "arn:${data.aws_partition.current.partition}"
  fs_arn       = "${local.arn}:elasticfilesystem:${var.region}:${var.account_id}:file-system/${var.efs_id}"
  close_prefix = "_boundary-close"
  functions    = toset(["intake", "workspace"])
}

data "archive_file" "intake" {
  type        = "zip"
  source_file = "${path.module}/../../lambda/pagerduty-intake/pagerduty_intake.py"
  output_path = "${path.module}/.terraform/intake.zip"
}

data "archive_file" "workspace" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambda/create-investigation"
  output_path = "${path.module}/.terraform/workspace.zip"
  excludes = [
    ".venv", ".pytest_cache", "__pycache__", "**/__pycache__", "**/*.pyc",
    "test_*", "conftest.py", "workspace_test_support.py", "Containerfile",
    "Makefile", "README.md", "pyproject.toml", "uv.lock", "pytest.ini",
  ]
}

resource "aws_cloudwatch_event_rule" "incident" {
  name = "${var.prefix}-incident-trigger"
  event_pattern = jsonencode({
    source        = [local.source]
    "detail-type" = ["PagerDuty Webhook"]
    detail = {
      event    = ["incident.trigger"]
      incident = { service = { id = [var.service_id] } }
    }
  })
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.prefix}-dlq"
  message_retention_seconds = 86400
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "intake" {
  name                       = "${var.prefix}-intake"
  visibility_timeout_seconds = 180
  message_retention_seconds  = 3600
  sqs_managed_sse_enabled    = true
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_sqs_queue_policy" "intake" {
  queue_url = aws_sqs_queue.intake.url
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.intake.arn
        Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.incident.arn } }
      },
      {
        Effect    = "Deny"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.intake.arn
        Condition = { ArnNotEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.incident.arn } }
      }
    ]
  })
}

resource "aws_cloudwatch_event_target" "intake" {
  rule = aws_cloudwatch_event_rule.incident.name
  arn  = aws_sqs_queue.intake.arn
  retry_policy {
    maximum_event_age_in_seconds = 300
    maximum_retry_attempts       = 3
  }
  depends_on = [aws_sqs_queue_policy.intake]
}

resource "aws_iam_role" "lambda" {
  for_each = local.functions
  name     = "${var.prefix}-${each.key}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  for_each          = local.functions
  name              = "/aws/lambda/${aws_iam_role.lambda[each.key].name}"
  retention_in_days = 3
}

resource "aws_iam_role_policy" "logs" {
  for_each = local.functions
  role     = aws_iam_role.lambda[each.key].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.lambda[each.key].arn}:log-stream:*"
    }]
  })
}

resource "aws_iam_role_policy" "workspace" {
  role = aws_iam_role.lambda["workspace"].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "elasticfilesystem:DescribeAccessPoints"
        Resource = local.fs_arn
      },
      {
        Effect   = "Allow"
        Action   = "elasticfilesystem:CreateAccessPoint"
        Resource = local.fs_arn
        Condition = { StringEquals = {
          "aws:RequestTag/BoundaryResource" = "investigation"
          "aws:RequestTag/ClusterID"        = var.cluster_id
        } }
      },
      {
        Effect   = "Allow"
        Action   = "elasticfilesystem:TagResource"
        Resource = local.fs_arn
        Condition = { StringEquals = {
          "aws:RequestTag/BoundaryResource" = "investigation"
          "aws:RequestTag/ClusterID"        = var.cluster_id
          "elasticfilesystem:CreateAction"  = "CreateAccessPoint"
        } }
      },
      {
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "${local.arn}:s3:::${var.audit_bucket}"
        Condition = { StringLike = { "s3:prefix" = [
          "${local.close_prefix}/requests/${var.cluster_id}/pd-*/",
          "${local.close_prefix}/status/${var.cluster_id}/pd-*.json",
        ] } }
      },
    ]
  })
}

resource "aws_lambda_function" "workspace" {
  function_name    = aws_iam_role.lambda["workspace"].name
  role             = aws_iam_role.lambda["workspace"].arn
  runtime          = "python3.11"
  handler          = "pagerduty_workspace.lambda_handler"
  filename         = data.archive_file.workspace.output_path
  source_code_hash = data.archive_file.workspace.output_base64sha256
  timeout          = 15
  environment {
    variables = {
      AWS_ACCOUNT_ID     = var.account_id
      EFS_FILESYSTEM_ID  = var.efs_id
      S3_AUDIT_BUCKET    = var.audit_bucket
      PAGERDUTY_CLUSTERS = jsonencode([var.cluster_id])
    }
  }
  depends_on = [aws_iam_role_policy.logs, aws_iam_role_policy.workspace]
}

resource "aws_iam_role_policy" "intake" {
  role = aws_iam_role.lambda["intake"].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
        Resource = aws_sqs_queue.intake.arn
      },
      {
        Effect   = "Allow"
        Action   = "lambda:InvokeFunction"
        Resource = aws_lambda_function.workspace.arn
      }
    ]
  })
}

resource "aws_lambda_function" "intake" {
  function_name    = aws_iam_role.lambda["intake"].name
  role             = aws_iam_role.lambda["intake"].arn
  runtime          = "python3.11"
  handler          = "pagerduty_intake.lambda_handler"
  filename         = data.archive_file.intake.output_path
  source_code_hash = data.archive_file.intake.output_base64sha256
  timeout          = 30
  environment {
    variables = {
      PAGERDUTY_SERVICE_ID  = var.service_id
      MOCK_PAGERDUTY_SOURCE = local.source
      MOCK_PAGERDUTY_ALERTS = jsonencode(var.mock_alerts)
      BOUNDARY_ROUTES       = jsonencode({ (var.cluster_id) = [var.region, aws_lambda_function.workspace.arn] })
    }
  }
  depends_on = [aws_iam_role_policy.logs, aws_iam_role_policy.intake]
}

resource "aws_lambda_event_source_mapping" "intake" {
  event_source_arn = aws_sqs_queue.intake.arn
  function_name    = aws_lambda_function.intake.arn
  batch_size       = 1
}

output "intake_log_group" { value = aws_cloudwatch_log_group.lambda["intake"].name }
output "dlq_url" { value = aws_sqs_queue.dlq.url }

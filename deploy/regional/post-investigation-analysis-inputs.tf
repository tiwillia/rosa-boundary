variable "post_investigation_analysis" {
  description = "Null: off. Empty object: immutable regional ECR bootstrap only. A tested ARM64 digest, numeric endpoint version and reviewed HTTPS destination prefix lists provision a manually invokable runtime. Dispatch and consumption require a separate opt-in."
  type = object({
    image_digest          = optional(string, "")
    runtime_version       = optional(string, "1")
    https_prefix_list_ids = optional(set(string), [])
    report_only           = optional(bool, true)
    processing_enabled    = optional(bool, false)
    # Concrete API Gateway stage including account, API ID and stage (no method/path).
    kb_stage_arn  = optional(string, "")
    kb_url        = optional(string, "")
    model_id      = optional(string, "us.anthropic.claude-haiku-5-5")
    pd_secret_arn = optional(string, "")
    alarm_actions = optional(set(string), [])
  })
  default = null
  validation {
    condition = var.post_investigation_analysis == null ? true : (
      (var.post_investigation_analysis.image_digest == "" ? !var.post_investigation_analysis.processing_enabled : can(regex("^sha256:[a-f0-9]{64}$", var.post_investigation_analysis.image_digest)) && length(var.post_investigation_analysis.https_prefix_list_ids) > 0) &&
      alltrue([for id in var.post_investigation_analysis.https_prefix_list_ids : can(regex("^pl-[0-9a-f]+$", id))]) &&
      can(regex("^[1-9][0-9]*$", var.post_investigation_analysis.runtime_version)) &&
      contains(keys(local.claude_inference_profile_foundation_models), var.post_investigation_analysis.model_id)
    )
    error_message = "Runtime requires a tested ARM64 sha256 digest, approved HTTPS prefix lists, a numbered endpoint version and a mapped inference profile. Bootstrap cannot enable processing."
  }
  validation {
    condition = var.post_investigation_analysis == null ? true : var.post_investigation_analysis.report_only ? (
      var.post_investigation_analysis.kb_url == "" && var.post_investigation_analysis.kb_stage_arn == ""
      ) : contains([for kb in regexall(local.analysis_kb_stage_pattern, var.post_investigation_analysis.kb_stage_arn) :
        var.post_investigation_analysis.kb_url == format("https://%s.execute-api.%s.amazonaws.com%s/v1",
    kb.api, kb.region, kb.stage == "$default" ? "" : "/${kb.stage}")], true)
    error_message = "Report-only accepts no KB credentials or destination. Publish mode requires an exact external execute-api stage ARN and its matching HTTPS base URL ending in /v1."
  }
  validation {
    condition     = var.post_investigation_analysis == null ? true : (var.post_investigation_analysis.pd_secret_arn == "" && !var.post_investigation_analysis.processing_enabled) || can(regex("^arn:aws:secretsmanager:${var.aws_region}:${var.aws_account_id}:secret:[A-Za-z0-9/_+=.@-]+$", var.post_investigation_analysis.pd_secret_arn))
    error_message = "Processing requires a reviewed PagerDuty read credential in one concrete regional Secrets Manager secret."
  }
}
# Derive both the destination and signing region from one concrete authorization boundary.
locals {
  analysis_kb_stage_pattern = "^arn:aws:execute-api:(?P<region>[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+):[0-9]{12}:(?P<api>[a-z0-9]{10})/(?P<stage>\\$default|[A-Za-z0-9_-]+)$"
  analysis_kb_stage         = try(regex(local.analysis_kb_stage_pattern, var.post_investigation_analysis.kb_stage_arn), null)
}

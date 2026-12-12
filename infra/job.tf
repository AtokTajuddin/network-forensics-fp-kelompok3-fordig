# job.tf
resource "azurerm_user_assigned_identity" "job" {
  name                = "id-nfp-job"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
}

resource "azurerm_role_assignment" "job_evidence" {
  scope                = local.evidence_scope
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.job.principal_id
}
resource "azurerm_role_assignment" "job_cases" {
  scope                = local.cases_scope
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.job.principal_id
}
resource "azurerm_role_assignment" "job_queue" {
  scope                = "${azurerm_storage_account.st.id}/queueServices/default/queues/nfp-jobs"
  role_definition_name = "Storage Queue Data Contributor"
  principal_id         = azurerm_user_assigned_identity.job.principal_id
}

resource "azurerm_log_analytics_workspace" "log" {
  name                = "log-nfp"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

# Sejak 2026 Azure membuat environment baru sebagai "Express" kalau mode tidak disebut,
# dan Express TIDAK mendukung Container Apps Jobs (ExpressEnvironmentResourceNotSupported).
# azurerm belum punya atribut environmentMode, jadi env dibuat lewat azapi dengan mode
# WorkloadProfiles sejak awal. Migrasi in-place (PATCH) env lama cae-nfp gagal 2x
# dengan internal server error Azure (2026-12-12), sehingga env lama ditinggalkan.
# Region: var.compute_location (East Asia), karena pembuatan env baru di Indonesia Central
# ditolak ManagedEnvironmentCapacityError (2026-12-13). Lihat notes/migrasi-east-asia.md.
resource "azapi_resource" "cae" {
  type      = "Microsoft.App/managedEnvironments@2026-07-01"
  name      = "cae-nfp-wp"
  parent_id = azurerm_resource_group.app.id
  location  = var.compute_location

  body = {
    properties = {
      environmentMode = "WorkloadProfiles"
      # Profile serverless: bayar per detik, scale-to-zero.
      workloadProfiles = [{
        name                = "Consumption"
        workloadProfileType = "Consumption"
      }]
      appLogsConfiguration = {
        destination = "log-analytics"
        logAnalyticsConfiguration = {
          customerId = azurerm_log_analytics_workspace.log.workspace_id
        }
      }
    }
  }

  # Write-only: shared key Log Analytics tidak disimpan di state maupun tampil di plan.
  sensitive_body = {
    properties = {
      appLogsConfiguration = {
        logAnalyticsConfiguration = {
          sharedKey = azurerm_log_analytics_workspace.log.primary_shared_key
        }
      }
    }
  }

  response_export_values = ["properties.environmentMode", "properties.provisioningState"]
}

resource "azurerm_container_app_job" "nfp" {
  name                         = "job-nfp"
  resource_group_name          = azurerm_resource_group.app.name
  location                     = var.compute_location
  container_app_environment_id = azapi_resource.cae.id
  replica_timeout_in_seconds   = 1800
  replica_retry_limit          = 0
  workload_profile_name        = "Consumption"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.job.id]
  }

  secret {
    name  = "queue-conn"
    value = azurerm_storage_account.st.primary_connection_string
  }

  # Package GHCR nfp private: Azure pull pakai PAT classic khusus read:packages.
  secret {
    name  = "ghcr-pull"
    value = var.ghcr_pull_token
  }
  registry {
    server               = "ghcr.io"
    username             = var.ghcr_username
    password_secret_name = "ghcr-pull"
  }

  event_trigger_config {
    parallelism              = 1
    replica_completion_count = 1
    scale {
      min_executions              = 0
      max_executions              = 2
      polling_interval_in_seconds = 60
      rules {
        name             = "queue"
        custom_rule_type = "azure-queue"
        metadata = {
          accountName = azurerm_storage_account.st.name
          queueName   = "nfp-jobs"
          queueLength = "1"
        }
        authentication {
          secret_name       = "queue-conn"
          trigger_parameter = "connection"
        }
      }
    }
  }

  template {
    container {
      name   = "nfp"
      image  = var.image
      cpu    = 2
      memory = "4Gi"
      env {
        name  = "NFP_STORAGE_ACCOUNT"
        value = azurerm_storage_account.st.name
      }
      env {
        name  = "NFP_QUEUE"
        value = "nfp-jobs"
      }
      env {
        name  = "NFP_MI_CLIENT_ID"
        value = azurerm_user_assigned_identity.job.client_id
      }
      env {
        name  = "NFP_AI_MODE"
        value = "off"
      }
      env {
        # FreeTSA (default di nfp.py) sempat HTTP 500 saat tes 2026-12-12; DigiCert Granted.
        name  = "NFP_TSA_URL"
        value = "http://timestamp.digicert.com"
      }
    }
  }

  # Setelah job dibuat, image di-update oleh GitHub Actions (deploy-worker.yml) ke tag
  # sha-<commit>. Tanpa ini, `terraform apply` berikutnya akan mengembalikan ke var.image.
  lifecycle {
    ignore_changes = [template[0].container[0].image]
  }

  depends_on = [
    azurerm_role_assignment.job_evidence,
    azurerm_role_assignment.job_cases,
    azurerm_role_assignment.job_queue,
  ]
}
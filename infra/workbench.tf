# workbench.tf: workbench on-demand per anggota (docs/adr/0004-workbench-on-demand-aci.md).
#
# Satu Azure Container Instances (ACI) per anggota, restart policy Never. Watchdog di dalam
# container (PID 1) keluar sendiri saat idle/TTL, jadi group berstatus Stopped dan compute
# tidak ditagih. Start lagi lewat Portal (Start), `az container start`, atau workflow GitHub.
#
# Urutan pertama kali: image nfp-workbench:main harus sudah ada di GHCR (workflow workbench
# di main) SEBELUM apply, karena ACI menarik image saat group dibuat.

variable "workbench_members" {
  type        = list(string)
  default     = ["atha", "nisrina", "oscar", "arya"]
  description = "Nama pendek anggota; tiap nama jadi container group wb-<nama>"
}
variable "workbench_location" {
  type    = string
  default = "indonesiacentral"
}
variable "workbench_image" {
  type    = string
  default = "ghcr.io/atoktajuddin/nfp-workbench:main"
}
# Kuota ACI StandardCores = 6 per region (subscription Students, dicek 2026-12-15).
# 1 vCPU x 4 anggota = 4 core, jadi keempat workbench bisa menyala bersamaan.
# 2 vCPU membuat start ke-4 gagal (ContainerGroupQuotaReached).
variable "workbench_cpu" {
  type    = number
  default = 1
}
variable "workbench_memory_gb" {
  type    = number
  default = 4
}
variable "workbench_idle_minutes" {
  type    = number
  default = 20
}
variable "workbench_ttl_hours" {
  type    = number
  default = 4
}

resource "azurerm_user_assigned_identity" "workbench" {
  name                = "id-nfp-workbench"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
}

# Built-in "Storage Blob Data Contributor" membawa action containers/delete, yang TIDAK
# bisa dibatasi kondisi ABAC (ABAC hanya berlaku untuk data action). Custom role ini
# menulis tanpa hak hapus sama sekali: blob maupun container.
resource "azurerm_role_definition" "blob_writer" {
  name        = "NFP Blob Writer tanpa delete (${azurerm_storage_account.st.name})"
  scope       = azurerm_storage_account.st.id
  description = "Baca/tulis blob tanpa delete. Dipakai workbench nfp (ADR-0004)."
  permissions {
    actions = ["Microsoft.Storage/storageAccounts/blobServices/containers/read"]
    data_actions = [
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action",
    ]
  }
  assignable_scopes = [azurerm_storage_account.st.id]
}

# 1) evidence: upload PCAP (wb submit). Tanpa delete; immutability 20 hari juga mencegah timpa.
resource "azurerm_role_assignment" "wb_evidence" {
  scope              = local.evidence_scope
  role_definition_id = azurerm_role_definition.blob_writer.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.workbench.principal_id
  principal_type     = "ServicePrincipal"
}

# 2) cases: baca semua hasil kasus (wb cases/verify/replay).
resource "azurerm_role_assignment" "wb_cases_read" {
  scope                = local.cases_scope
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azurerm_user_assigned_identity.workbench.principal_id
  principal_type       = "ServicePrincipal"
}

# 3) cases: tulis HANYA di _workbench/ (rekaman audit + snapshot state) dan _config/
#    (rule aktif lewat `wb rules push`, ADR-0006). Hasil pipeline dan _index/ tidak bisa
#    diubah dari workbench. Tanpa delete (custom role), jadi rule tidak bisa dihapus.
resource "azurerm_role_assignment" "wb_cases_write" {
  scope              = local.cases_scope
  role_definition_id = azurerm_role_definition.blob_writer.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.workbench.principal_id
  principal_type     = "ServicePrincipal"
  condition_version  = "2.0"
  condition          = <<-EOT
    (
     (
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'})
      AND
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action'})
     )
     OR
     (
      @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringStartsWith '_workbench/'
      OR
      @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringStartsWith '_config/'
     )
    )
  EOT
}

# 4) queue nfp-jobs: lihat jumlah pesan menunggu (wb status). Reader tidak bisa dequeue.
resource "azurerm_role_assignment" "wb_queue" {
  scope                = "${azurerm_storage_account.st.id}/queueServices/default/queues/${azurerm_storage_queue.jobs.name}"
  role_definition_name = "Storage Queue Data Reader"
  principal_id         = azurerm_user_assigned_identity.workbench.principal_id
  principal_type       = "ServicePrincipal"
}

# 5) job-nfp: daftar eksekusi (wb status).
resource "azurerm_role_assignment" "wb_job" {
  scope                = azurerm_container_app_job.nfp.id
  role_definition_name = "Container Apps Jobs Operator"
  principal_id         = azurerm_user_assigned_identity.workbench.principal_id
  principal_type       = "ServicePrincipal"
}

# 6) log-nfp: log console tiap eksekusi (wb logs).
resource "azurerm_role_assignment" "wb_logs" {
  scope                = azurerm_log_analytics_workspace.log.id
  role_definition_name = "Log Analytics Reader"
  principal_id         = azurerm_user_assigned_identity.workbench.principal_id
  principal_type       = "ServicePrincipal"
}

resource "azurerm_container_group" "wb" {
  for_each            = toset(var.workbench_members)
  name                = "wb-${each.key}"
  resource_group_name = azurerm_resource_group.app.name
  location            = var.workbench_location
  os_type             = "Linux"
  ip_address_type     = "None" # tanpa IP publik; akses hanya lewat Portal Connect / az container exec
  restart_policy      = "Never"

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.workbench.id]
  }

  image_registry_credential {
    server   = "ghcr.io"
    username = var.ghcr_username
    password = var.ghcr_pull_token
  }

  container {
    name   = "workbench"
    image  = var.workbench_image
    cpu    = var.workbench_cpu
    memory = var.workbench_memory_gb
    environment_variables = {
      WB_MEMBER           = each.key
      WB_IMAGE            = var.workbench_image
      WB_IDLE_MIN         = tostring(var.workbench_idle_minutes)
      WB_TTL_HOURS        = tostring(var.workbench_ttl_hours)
      WB_SUBSCRIPTION_ID  = var.subscription_id
      WB_RESOURCE_GROUP   = azurerm_resource_group.app.name
      WB_JOB_NAME         = azurerm_container_app_job.nfp.name
      WB_LOG_WORKSPACE_ID = azurerm_log_analytics_workspace.log.workspace_id
      AZURE_CLIENT_ID     = azurerm_user_assigned_identity.workbench.client_id
      NFP_STORAGE_ACCOUNT = azurerm_storage_account.st.name
      NFP_QUEUE           = azurerm_storage_queue.jobs.name
      NFP_AI_MODE         = "off"
      NFP_TSA_URL         = "http://timestamp.digicert.com"
    }
  }

  # stdout watchdog (mulai, restore, alasan berhenti, upload) masuk ke log-nfp.
  diagnostics {
    log_analytics {
      workspace_id  = azurerm_log_analytics_workspace.log.workspace_id
      workspace_key = azurerm_log_analytics_workspace.log.primary_shared_key
    }
  }

  tags = {
    purpose = "nfp-workbench"
    member  = each.key
  }

  depends_on = [
    azurerm_role_assignment.wb_cases_read,
    azurerm_role_assignment.wb_cases_write,
  ]
}

# GitHub Actions (workflow workbench, workflow_dispatch) boleh start workbench.
resource "azurerm_role_assignment" "github_wb_start" {
  for_each             = azurerm_container_group.wb
  scope                = each.value.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.github.principal_id
  principal_type       = "ServicePrincipal"
}

output "workbench_groups" {
  value = { for k, g in azurerm_container_group.wb : k => g.name }
}

# github.tf: identitas GitHub Actions untuk deploy otomatis setelah PR di-merge ke main.
#
# Tenant ITS melarang mahasiswa membuat App Registration (allowedToCreateApps = false),
# jadi login OIDC memakai User-Assigned Managed Identity + federated credential.
# Tidak ada password/secret Azure yang disimpan di GitHub.

variable "github_repo" {
  type        = string
  default     = "AtokTajuddin/network-forensics-fp-kelompok3-fordig"
  description = "owner/repo persis seperti di URL GitHub (subject OIDC peka huruf besar-kecil)"
}

# GitHub kini menyertakan ID numerik owner & repo di subject OIDC:
#   repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:refs/heads/main
# (terlihat di error AADSTS700213, 2026-12-13). ID ini publik, bukan rahasia:
#   curl -s https://api.github.com/repos/<owner>/<repo> | jq '.owner.id, .id'
variable "github_owner_id" {
  type    = number
  default = 179892140
}
variable "github_repo_id" {
  type    = number
  default = 1486407869
}

resource "azurerm_user_assigned_identity" "github" {
  name                = "id-nfp-github"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
}

# Hanya workflow yang berjalan di branch main yang boleh login.
# Workflow pull_request (kode yang belum di-approve) tidak punya subject ini, jadi ditolak Azure.
resource "azurerm_federated_identity_credential" "github_main" {
  name                      = "github-main"
  user_assigned_identity_id = azurerm_user_assigned_identity.github.id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = "https://token.actions.githubusercontent.com"
  subject                   = "repo:${split("/", var.github_repo)[0]}@${var.github_owner_id}/${split("/", var.github_repo)[1]}@${var.github_repo_id}:ref:refs/heads/main"
}

# 1) Rules: tulis/baca blob HANYA di bawah cases/_config/ (ABAC condition).
#    Hasil kasus lain di container cases tidak bisa dibaca maupun diubah oleh CI.
resource "azurerm_role_assignment" "github_rules" {
  scope                = local.cases_scope
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.github.principal_id
  principal_type       = "ServicePrincipal"
  condition_version    = "2.0"
  condition            = <<-EOT
    (
     (
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'})
      AND
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'})
      AND
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action'})
      AND
      !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete'})
     )
     OR
     (
      @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringStartsWith '_config/'
     )
    )
  EOT
}

# 2) Worker: ganti image job-nfp. `az containerapp job update` juga memeriksa hak
#    "join" ke environment dan "assign" ke identity job (LinkedAuthorization).
resource "azurerm_role_assignment" "github_job" {
  scope                = azurerm_container_app_job.nfp.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.github.principal_id
  principal_type       = "ServicePrincipal"
}
resource "azurerm_role_assignment" "github_cae_join" {
  scope                = azapi_resource.cae.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_user_assigned_identity.github.principal_id
  principal_type       = "ServicePrincipal"
}
resource "azurerm_role_assignment" "github_job_identity" {
  scope                = azurerm_user_assigned_identity.job.id
  role_definition_name = "Managed Identity Operator"
  principal_id         = azurerm_user_assigned_identity.github.principal_id
  principal_type       = "ServicePrincipal"
}

# Nilai untuk GitHub → Settings → Secrets and variables → Actions.
output "github_actions_settings" {
  value = {
    secrets = {
      AZURE_CLIENT_ID       = azurerm_user_assigned_identity.github.client_id
      AZURE_TENANT_ID       = azurerm_user_assigned_identity.github.tenant_id
      AZURE_SUBSCRIPTION_ID = var.subscription_id
    }
    variables = {
      NFP_STORAGE_ACCOUNT = azurerm_storage_account.st.name
    }
  }
}

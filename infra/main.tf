variable "subscription_id" { type = string }
variable "location" { type = string }
variable "storage_account_name" { type = string }
variable "image" { type = string }


resource "azurerm_resource_group" "evidence" {
  name     = "rg-nfp-evidence"
  location = var.location
}

resource "azurerm_resource_group" "app" {
  name     = "rg-nfp-app"
  location = var.location
}
# Pull image private dari GHCR. Token JANGAN ditulis di tfvars: isi lewat env
#   read -s -P "PAT read:packages: " TF_VAR_ghcr_pull_token; set -x TF_VAR_ghcr_pull_token $TF_VAR_ghcr_pull_token
variable "ghcr_username" {
  type    = string
  default = "atoktajuddin"
}
variable "ghcr_pull_token" {
  type      = string
  sensitive = true
}

# Region khusus Container Apps (environment + job). Storage, Event Grid, queue,
# identity, dan Log Analytics tetap di var.location. Pembuatan env di indonesiacentral
# ditolak ManagedEnvironmentCapacityError (2026-12-13). Region lain yang diizinkan policy
# Students dan mendukung ACA: malaysiawest, koreacentral.
variable "compute_location" {
  type    = string
  default = "eastasia"
}

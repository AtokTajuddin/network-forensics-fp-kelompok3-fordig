# versions.tf
terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    azuread = { source = "hashicorp/azuread", version = "~> 3.0" }
    azapi   = { source = "azure/azapi", version = "~> 2.0" }
  }
  backend "azurerm" {
    use_azuread_auth     = true
    tenant_id            = "<tenant-id>"
    storage_account_name = "sttfnfpxxxxxx"
    container_name       = "tfstate"
    key                  = "nfp-app.tfstate"
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}
provider "azuread" {}
provider "azapi" {}
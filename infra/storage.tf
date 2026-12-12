# storage.tf
resource "azurerm_storage_account" "st" {
  name                            = var.storage_account_name
  resource_group_name             = azurerm_resource_group.evidence.name
  location                        = azurerm_resource_group.evidence.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  min_tls_version                 = "TLS1_2"
}

resource "azurerm_storage_container" "evidence" {
  name               = "evidence"
  storage_account_id = azurerm_storage_account.st.id
}
resource "azurerm_storage_container" "cases" {
  name               = "cases"
  storage_account_id = azurerm_storage_account.st.id
}
resource "azurerm_storage_queue" "jobs" {
  name               = "nfp-jobs"
  storage_account_id = azurerm_storage_account.st.id
}

resource "azurerm_storage_container_immutability_policy" "evidence" {
  storage_container_resource_manager_id = local.evidence_scope
  immutability_period_in_days           = 20
  locked                                = false # jangan pernah true
  depends_on                            = [azurerm_storage_container.evidence]
}
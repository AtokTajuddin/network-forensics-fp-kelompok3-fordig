# eventgrid.tf
resource "azurerm_eventgrid_system_topic" "st" {
  name                = "egt-nfp"
  resource_group_name = azurerm_resource_group.evidence.name
  location            = azurerm_resource_group.evidence.location
  source_resource_id  = azurerm_storage_account.st.id
  topic_type          = "Microsoft.Storage.StorageAccounts"
}

resource "azurerm_eventgrid_system_topic_event_subscription" "evidence" {
  name                 = "evidence-to-queue"
  system_topic         = azurerm_eventgrid_system_topic.st.name
  resource_group_name  = azurerm_resource_group.evidence.name
  included_event_types = ["Microsoft.Storage.BlobCreated"]

  subject_filter {
    subject_begins_with = "/blobServices/default/containers/evidence/"
  }
  advanced_filter {
    string_in {
      key    = "data.api"
      values = ["PutBlob", "PutBlockList"]
    }
  }
  storage_queue_endpoint {
    storage_account_id                    = azurerm_storage_account.st.id
    queue_name                            = azurerm_storage_queue.jobs.name
    queue_message_time_to_live_in_seconds = 86400
  }
}
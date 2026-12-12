variable "members_same_tenant"{
    type=map(string)
    default ={}
}

variable "members_guest"{
    type=map(string) # Untuk guest account email diluar tennant
    default={}
}

data "azuread_user" "member"{
    for_each = var.members_same_tenant
    user_principal_name=each.value
}
resource "azuread_invitation" "member"{
    for_each=var.members_guest
    user_email_address = each.value
    user_display_name = each.key
    redirect_url = "https://portal.azure.com"
    message {
      body="Akses Azure untuk FP Digital Forensics Kelompok 3"
    }
}

locals {
  member_ids=merge(
    {for k,u in data.azuread_user.member : k => u.object_id},
    {for k,i in azuread_invitation.member : k => i.user_id},
  )
    evidence_scope = "${azurerm_storage_account.st.id}/blobServices/default/containers/evidence"
    cases_scope    = "${azurerm_storage_account.st.id}/blobServices/default/containers/cases"
}


resource "azurerm_role_assignment""app_contrib"{
    for_each = local.member_ids
    scope=azurerm_resource_group.app.id
    role_definition_name = "Contributor"
    principal_id = each.value
}

resource "azurerm_role_assignment""evidence_reader"{
    for_each = local.member_ids
    scope=azurerm_resource_group.evidence.id
    role_definition_name = "Reader"
    principal_id = each.value
}

resource "azurerm_role_assignment""evidence_upload"{
    for_each = local.member_ids
    scope=local.evidence_scope
    role_definition_name = "Storage Blob Data Contributor"
    principal_id = each.value
}

resource "azurerm_role_assignment""cases_read"{
    for_each = local.member_ids
    scope=local.cases_scope
    role_definition_name = "Storage Blob Data Reader"
    principal_id = each.value
}

output "invite_redeem_urls"{
    value = {for k,i in azuread_invitation.member : k => i.redeem_url}
    sensitive = true
}
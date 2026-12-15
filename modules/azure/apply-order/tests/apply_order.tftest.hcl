# terraform test, offline: both providers are mocked, and each create and destroy of Xshield's rules in a group of yours
# runs a local-exec that logs it. Copy ../*.tf, ../apply-order/apply_order_override.tf and this tests directory into an
# empty directory, and run terraform init and terraform test there. Delete apply-order.log before running the test again.
#
# A workload's deny sits behind its allows in your group. An apply must never leave the deny in force without the allows
# ahead of it: it writes a new allow before the deny and before the allow it replaces comes off, and takes the deny off
# before the allows.

mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = { subscription_id = "11111111-2222-3333-4444-555555555555" }
  }
  mock_data "azurerm_network_security_group" {
    defaults = {
      security_rule = [
        { name = "allow-ssh", priority = 300, direction = "Inbound", access = "Allow", protocol = "Tcp", description = "", source_port_range = "*", source_port_ranges = [], destination_port_range = "22", destination_port_ranges = [], source_address_prefix = "VirtualNetwork", source_address_prefixes = [], destination_address_prefix = "*", destination_address_prefixes = [], source_application_security_group_ids = [], destination_application_security_group_ids = [] },
        { name = "CT-Rule-Allow-89dbc7f62dbc", priority = 110, direction = "Inbound", access = "Allow", protocol = "Tcp", description = "", source_port_range = "*", source_port_ranges = [], destination_port_range = "443", destination_port_ranges = [], source_address_prefix = "10.0.0.0/8", source_address_prefixes = [], destination_address_prefix = "10.1.0.4/32", destination_address_prefixes = [], source_application_security_group_ids = [], destination_application_security_group_ids = [] },
      ]
    }
  }
  mock_data "azurerm_virtual_network" {
    defaults = { subnets = ["snet-app", "snet-old", "snet-db"] }
  }
}

# Every subnet the snapshots below name exists, in a virtual network Azure lists.
override_data {
  target = data.azurerm_resources.virtual_networks
  values = {
    resources = [
      {
        id                  = "/subscriptions/sub-a/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-a"
        name                = "vnet-a"
        type                = "Microsoft.Network/virtualNetworks"
        location            = "eastus2"
        resource_group_name = "rg-net"
        tags                = {}
      },
      {
        id                  = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-a"
        name                = "vnet-a"
        type                = "Microsoft.Network/virtualNetworks"
        location            = "eastus2"
        resource_group_name = "rg-net"
        tags                = {}
      },
      {
        id                  = "/subscriptions/sub-a/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-b"
        name                = "vnet-b"
        type                = "Microsoft.Network/virtualNetworks"
        location            = "eastus2"
        resource_group_name = "rg-net"
        tags                = {}
      },
    ]
  }
}

# Your group exists: Azure lists it in the subscription.
override_data {
  target = data.azurerm_resources.customer_network_security_groups
  values = {
    resources = [
      {
        id                  = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-snet-owner"
        name                = "nsg-snet-owner"
        type                = "Microsoft.Network/networkSecurityGroups"
        location            = "eastus2"
        resource_group_name = "rg-net"
        tags                = {}
      },
    ]
  }
}

mock_provider "xshield" {
  mock_data "xshield_azure_enforcement_snapshot" {
    defaults = {
      published                       = true
      version                         = "v44"
      network_security_groups         = {}
      interface_associations          = {}
      subnet_associations             = {}
      held_interface_associations     = {}
      held_subnet_associations        = {}
      released_interface_associations = {}
      released_subnet_associations    = {}
      assets = {
        "web" = { level = "subnet", network_security_groups = [], customer_network_security_groups = ["customer-nsg-5b8ff476f40c"] }
      }
      customer_network_security_groups = {
        "customer-nsg-5b8ff476f40c" = {
          id                  = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-snet-owner"
          resource_group_name = "rg-net"
          name                = "nsg-snet-owner"
          security_rules      = []
          subnets             = { "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-a/subnets/snet-app" = ["web"] }
        }
      }
    }
  }
}

variables {
  region = "eastus2"
}

run "the_first_version_writes_its_allow_before_its_deny" {
  override_data {
    target = data.xshield_azure_security_rules.customer
    values = {
      published      = true
      security_rules = []
      xshield_security_rules = [
        { name = "CT-Rule-Allow-0000000000a1", description = "", priority = 100, direction = "Inbound", access = "Allow", protocol = "Tcp", source_address_prefix = "10.0.0.0/8", source_address_prefixes = [], source_application_security_group_ids = [], destination_address_prefix = "10.1.0.4/32", destination_address_prefixes = [], destination_application_security_group_ids = [], source_port_range = "*", source_port_ranges = [], destination_port_range = "443", destination_port_ranges = [] },
        { name = "CT-Rule-Deny-0000000000d1", description = "", priority = 101, direction = "Inbound", access = "Deny", protocol = "Tcp", source_address_prefix = "10.0.0.0/8", source_address_prefixes = [], source_application_security_group_ids = [], destination_address_prefix = "10.1.0.4/32", destination_address_prefixes = [], destination_application_security_group_ids = [], source_port_range = "*", source_port_ranges = [], destination_port_range = "*", destination_port_ranges = [] }
      ]
    }
  }

  assert {
    condition     = keys(azurerm_network_security_rule.customer_deny) == ["customer-nsg-5b8ff476f40c/CT-Rule-Deny-0000000000d1"] && index(split("\n", file("apply-order.log")), "create allow CT-Rule-Allow-0000000000a1") < index(split("\n", file("apply-order.log")), "create deny CT-Rule-Deny-0000000000d1")
    error_message = "The deny was written before the allow ahead of it:\n${file("apply-order.log")}"
  }
}

run "an_allow_a_version_replaces_comes_off_only_after_the_new_one_is_written" {
  override_data {
    target = data.xshield_azure_security_rules.customer
    values = {
      published      = true
      security_rules = []
      xshield_security_rules = [
        { name = "CT-Rule-Allow-0000000000b2", description = "", priority = 102, direction = "Inbound", access = "Allow", protocol = "Tcp", source_address_prefix = "10.0.0.0/8", source_address_prefixes = [], source_application_security_group_ids = [], destination_address_prefix = "10.1.0.4/32", destination_address_prefixes = [], destination_application_security_group_ids = [], source_port_range = "*", source_port_ranges = [], destination_port_range = "8443", destination_port_ranges = [] },
        { name = "CT-Rule-Deny-0000000000d1", description = "", priority = 101, direction = "Inbound", access = "Deny", protocol = "Tcp", source_address_prefix = "10.0.0.0/8", source_address_prefixes = [], source_application_security_group_ids = [], destination_address_prefix = "10.1.0.4/32", destination_address_prefixes = [], destination_application_security_group_ids = [], source_port_range = "*", source_port_ranges = [], destination_port_range = "*", destination_port_ranges = [] }
      ]
    }
  }

  assert {
    condition     = keys(azurerm_network_security_rule.customer_allow) == ["customer-nsg-5b8ff476f40c/CT-Rule-Allow-0000000000b2"] && contains(split("\n", file("apply-order.log")), "destroy allow CT-Rule-Allow-0000000000a1") && index(split("\n", file("apply-order.log")), "create allow CT-Rule-Allow-0000000000b2") < index(split("\n", file("apply-order.log")), "destroy allow CT-Rule-Allow-0000000000a1")
    error_message = "The old allow came off before the new one was written, leaving the deny without an allow ahead of it:\n${file("apply-order.log")}"
  }
}

run "an_undeploy_takes_the_deny_off_before_the_allows" {
  override_data {
    target = data.xshield_azure_security_rules.customer
    values = {
      published              = true
      security_rules         = []
      xshield_security_rules = []
    }
  }

  assert {
    condition     = length(azurerm_network_security_rule.customer_allow) + length(azurerm_network_security_rule.customer_deny) == 0 && contains(split("\n", file("apply-order.log")), "destroy allow CT-Rule-Allow-0000000000b2") && index(split("\n", file("apply-order.log")), "destroy deny CT-Rule-Deny-0000000000d1") < index(split("\n", file("apply-order.log")), "destroy allow CT-Rule-Allow-0000000000b2")
    error_message = "An allow came off while the deny behind it was still in force:\n${file("apply-order.log")}"
  }
}

# Logs each create and destroy of Xshield's rules in a group of yours to apply-order.log, in the order the apply makes
# them. An allow's create and a deny's destroy wait a second before they log, so a step not ordered after one logs first.
# A copy of the module with this file beside its own is the module apply-order/tests runs.

resource "azurerm_network_security_rule" "customer_allow" {
  provisioner "local-exec" {
    command = "sleep 1 && echo 'create allow ${each.value.name}' >> apply-order.log"
  }
  provisioner "local-exec" {
    when    = destroy
    command = "echo 'destroy allow ${self.name}' >> apply-order.log"
  }
}

resource "azurerm_network_security_rule" "customer_deny" {
  provisioner "local-exec" {
    command = "echo 'create deny ${each.value.name}' >> apply-order.log"
  }
  provisioner "local-exec" {
    when    = destroy
    command = "sleep 1 && echo 'destroy deny ${self.name}' >> apply-order.log"
  }
}

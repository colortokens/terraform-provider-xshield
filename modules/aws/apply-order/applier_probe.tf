# Logs when the module learns who runs the apply. A read made at plan returns the same mocked ARN every time and
# replaces nothing; one left until the apply is unknown in the plan, so it replaces this and logs again.
resource "terraform_data" "applier" {
  triggers_replace = data.aws_caller_identity.applying[*].arn

  provisioner "local-exec" {
    command = "echo 'read the applier of ${local.snap.version}' >> apply-order.log"
  }
}

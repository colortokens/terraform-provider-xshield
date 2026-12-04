package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// Xshield answers an Azure route with this code when the caller's tenant has no cloud connector for the subscription.
const codeAccountUnknown = "accountUnknown"

func isAzureAccountUnknown(err error) bool {
	return isAPIRefusal(err, http.StatusNotFound, codeAccountUnknown)
}

func (a cloudSnapshotAPI) addAzureAccountUnknownError(ctx context.Context, diags *diag.Diagnostics, subscription string, err error) {
	diags.AddError("Xshield does not know subscription "+subscription,
		fmt.Sprintf("Xshield does not know subscription %s %s.\n\n%s", subscription, a.tenantAdvice(ctx), err))
}

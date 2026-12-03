package cloudauth

import "testing"

func TestAWSEndpointsFollowThePartition(t *testing.T) {
	cases := map[string]string{
		"us-east-1":     "https://kms.us-east-1.amazonaws.com/",
		"us-gov-west-1": "https://kms.us-gov-west-1.amazonaws.com/",
		"cn-north-1":    "https://kms.cn-north-1.amazonaws.com.cn/",
	}
	for region, want := range cases {
		if got, err := AWSServiceEndpoint("kms", region); err != nil || got != want {
			t.Errorf("AWSServiceEndpoint(kms, %s) = %s, %v; want %s", region, got, err, want)
		}
	}
}

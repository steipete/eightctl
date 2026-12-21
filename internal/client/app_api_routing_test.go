package client

import (
	"context"
	"testing"
)

func TestAppAPIReadRouting(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(*Client) error
		path string
	}{
		{"temperature events", func(c *Client) error {
			var out any
			return c.TempModes().TempEvents(context.Background(), "", "", &out)
		}, "/v1/users/uid/temp-events"},
		{"autopilot details", func(c *Client) error { _, err := c.Autopilot().Details(context.Background()); return err }, "/v1/users/uid/autopilotDetails"},
		{"autopilot history", func(c *Client) error { _, err := c.Autopilot().History(context.Background()); return err }, "/v1/users/uid/autopilot-history"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, records, cleanup := newRecordingClient(t)
			defer cleanup()
			c.BaseURL += "/legacy-client-api"
			if err := tc.call(c); err != nil {
				t.Fatal(err)
			}
			if len(*records) != 1 || (*records)[0].Path != tc.path {
				t.Fatalf("requests = %+v; want app API path %s", *records, tc.path)
			}
		})
	}
}

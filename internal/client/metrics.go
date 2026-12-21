package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

type MetricsActions struct{ c *Client }

func (c *Client) Metrics() *MetricsActions { return &MetricsActions{c: c} }

func (m *MetricsActions) Trends(ctx context.Context, from, to, tz string, out any) error {
	if err := m.c.requireUser(ctx); err != nil {
		return err
	}
	q := trendQuery(resolveTZ(tz))
	if from != "" {
		q.Set("from", from)
	}
	if to != "" {
		q.Set("to", to)
	}
	path := fmt.Sprintf("/users/%s/trends", m.c.UserID)
	return m.c.do(ctx, http.MethodGet, path, q, nil, out)
}

func (m *MetricsActions) Intervals(ctx context.Context, sessionID string, out any) error {
	if err := m.c.requireUser(ctx); err != nil {
		return err
	}
	path := fmt.Sprintf("/users/%s/intervals/%s", m.c.UserID, sessionID)
	return m.c.do(ctx, http.MethodGet, path, nil, nil, out)
}

func trendQuery(tz string) url.Values {
	return url.Values{
		"tz":                   {tz},
		"include-main":         {"false"},
		"include-all-sessions": {"true"},
		"model-version":        {"v2"},
	}
}

package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
)

var ymdPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

type TempModes struct{ c *Client }

func (c *Client) TempModes() *TempModes { return &TempModes{c: c} }

// Nap mode controls
func (t *TempModes) NapActivate(ctx context.Context) error {
	return t.simplePost(ctx, "/temperature/nap-mode/activate")
}

func (t *TempModes) NapDeactivate(ctx context.Context) error {
	return t.simplePost(ctx, "/temperature/nap-mode/deactivate")
}

func (t *TempModes) NapExtend(ctx context.Context) error {
	return t.simplePost(ctx, "/temperature/nap-mode/extend")
}

func (t *TempModes) NapStatus(ctx context.Context, out any) error {
	return t.simpleGet(ctx, "/temperature/nap-mode/status", out)
}

// Hot flash controls
func (t *TempModes) HotFlashActivate(ctx context.Context) error {
	return t.simplePost(ctx, "/temperature/hot-flash-mode/activate")
}

func (t *TempModes) HotFlashDeactivate(ctx context.Context) error {
	return t.simplePost(ctx, "/temperature/hot-flash-mode/deactivate")
}

func (t *TempModes) HotFlashStatus(ctx context.Context, out any) error {
	return t.simpleGet(ctx, "/temperature/hot-flash-mode", out)
}

// Temp events history (served by app-api.8slp.net; requires ISO-8601 timestamps).
func (t *TempModes) TempEvents(ctx context.Context, from, to string, out any) error {
	if err := t.c.requireUser(ctx); err != nil {
		return err
	}
	q := url.Values{}
	if from != "" {
		if ymdPattern.MatchString(from) {
			from += "T00:00:00Z"
		}
		q.Set("from", from)
	}
	if to != "" {
		if ymdPattern.MatchString(to) {
			to += "T23:59:59Z"
		}
		q.Set("to", to)
	}
	u := fmt.Sprintf("%s/users/%s/temp-events", appAPIBaseURL, t.c.UserID)
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return t.c.doURL(ctx, http.MethodGet, u, nil, out)
}

func (t *TempModes) simplePost(ctx context.Context, suffix string) error {
	if err := t.c.requireUser(ctx); err != nil {
		return err
	}
	path := fmt.Sprintf("/users/%s%s", t.c.UserID, suffix)
	return t.c.do(ctx, http.MethodPost, path, nil, map[string]string{}, nil)
}

func (t *TempModes) simpleGet(ctx context.Context, suffix string, out any) error {
	if err := t.c.requireUser(ctx); err != nil {
		return err
	}
	path := fmt.Sprintf("/users/%s%s", t.c.UserID, suffix)
	return t.c.do(ctx, http.MethodGet, path, nil, nil, out)
}

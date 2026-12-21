package client

import (
	"context"
	"fmt"
	"net/http"
)

type DeviceActions struct{ c *Client }

func (c *Client) Device() *DeviceActions { return &DeviceActions{c: c} }

func (d *DeviceActions) read(ctx context.Context, suffix string) (any, error) {
	id, err := d.c.EnsureDeviceID(ctx)
	if err != nil {
		return nil, err
	}
	var res any
	err = d.c.do(ctx, http.MethodGet, "/devices/"+id+suffix, nil, nil, &res)
	return res, err
}

func (d *DeviceActions) Info(ctx context.Context) (any, error) {
	return d.read(ctx, "")
}

func (d *DeviceActions) Peripherals(ctx context.Context) (any, error) {
	return d.read(ctx, "/peripherals")
}

func (d *DeviceActions) Owner(ctx context.Context) (any, error) {
	id, err := d.c.EnsureDeviceID(ctx)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/devices/%s/owner", id)
	var res any
	if err := d.c.do(ctx, http.MethodGet, path, nil, nil, &res); err == nil {
		return res, nil
	}
	// Fallback: extract ownerId from device info when /owner endpoint is unavailable.
	info, err := d.Info(ctx)
	if err != nil {
		return nil, err
	}
	if m, ok := info.(map[string]any); ok {
		if result, ok := m["result"].(map[string]any); ok {
			if ownerID, ok := result["ownerId"].(string); ok {
				return map[string]any{"ownerId": ownerID}, nil
			}
		}
	}
	return nil, fmt.Errorf("owner not found in device info")
}

func (d *DeviceActions) Warranty(ctx context.Context) (any, error) {
	return d.read(ctx, "/warranty")
}

func (d *DeviceActions) Online(ctx context.Context) (any, error) {
	return d.read(ctx, "/online")
}

func (d *DeviceActions) PrimingTasks(ctx context.Context) (any, error) {
	return d.read(ctx, "/priming/tasks")
}

func (d *DeviceActions) PrimingSchedule(ctx context.Context) (any, error) {
	return d.read(ctx, "/priming/schedule")
}

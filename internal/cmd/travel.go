package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

var travelCmd = &cobra.Command{Use: "travel", Short: "Travel / jetlag endpoints"}

var travelTripsCmd = readCommand("trips", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Travel().Trips(ctx) })

var travelCreateTripCmd = &cobra.Command{Use: "create-trip", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	body := map[string]any{}
	if v, _ := cmd.Flags().GetString("destination"); v != "" {
		body["destination"] = v
	}
	if v, _ := cmd.Flags().GetString("start-date"); v != "" {
		body["startDate"] = v
	}
	if v, _ := cmd.Flags().GetString("end-date"); v != "" {
		body["endDate"] = v
	}
	if v, _ := cmd.Flags().GetString("trip-timezone"); v != "" {
		body["timezone"] = v
	}
	if len(body) == 0 {
		return fmt.Errorf("provide at least --destination or --start-date/--end-date")
	}
	cl := configuredClient()
	return cl.Travel().CreateTrip(cmd.Context(), body)
}}

var travelDeleteTripCmd = &cobra.Command{Use: "delete-trip", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	id, _ := cmd.Flags().GetString("trip")
	if id == "" {
		return fmt.Errorf("--trip required")
	}
	cl := configuredClient()
	return cl.Travel().DeleteTrip(cmd.Context(), id)
}}

var travelPlansCmd = &cobra.Command{Use: "plans", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	trip, _ := cmd.Flags().GetString("trip")
	cl := configuredClient()
	res, err := cl.Travel().Plans(cmd.Context(), trip)
	if err != nil {
		return err
	}
	return printRows([]string{"plans"}, []map[string]any{{"plans": res}})
}}

var travelCreatePlanCmd = &cobra.Command{Use: "create-plan", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	trip, _ := cmd.Flags().GetString("trip")
	if trip == "" {
		return fmt.Errorf("--trip required")
	}
	body := travelPlanFields(cmd)
	cl := configuredClient()
	return cl.Travel().CreatePlan(cmd.Context(), trip, body)
}}

var travelUpdatePlanCmd = &cobra.Command{Use: "update-plan", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	plan, _ := cmd.Flags().GetString("plan")
	if plan == "" {
		return fmt.Errorf("--plan required")
	}
	patch := travelPlanFields(cmd)
	if len(patch) == 0 {
		return fmt.Errorf("no fields to update")
	}
	cl := configuredClient()
	return cl.Travel().UpdatePlan(cmd.Context(), plan, patch)
}}

var travelTasksCmd = &cobra.Command{Use: "tasks", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	plan, _ := cmd.Flags().GetString("plan")
	cl := configuredClient()
	res, err := cl.Travel().PlanTasks(cmd.Context(), plan)
	if err != nil {
		return err
	}
	return printRows([]string{"tasks"}, []map[string]any{{"tasks": res}})
}}

var travelAirportCmd = &cobra.Command{Use: "airport-search", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	query, _ := cmd.Flags().GetString("query")
	cl := configuredClient()
	res, err := cl.Travel().AirportSearch(cmd.Context(), query)
	if err != nil {
		return err
	}
	return printRows([]string{"airports"}, []map[string]any{{"airports": res}})
}}

var travelFlightCmd = &cobra.Command{Use: "flight-status", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	flight, _ := cmd.Flags().GetString("flight")
	cl := configuredClient()
	res, err := cl.Travel().FlightStatus(cmd.Context(), flight)
	if err != nil {
		return err
	}
	return printRows([]string{"flight"}, []map[string]any{{"flight": res}})
}}

func travelPlanFields(cmd *cobra.Command) map[string]any {
	body := map[string]any{}
	if v, _ := cmd.Flags().GetString("name"); v != "" {
		body["name"] = v
	}
	if v, _ := cmd.Flags().GetString("date"); v != "" {
		body["date"] = v
	}
	return body
}

func init() {
	travelPlansCmd.Flags().String("trip", "", "trip id")
	_ = travelPlansCmd.MarkFlagRequired("trip")
	travelTasksCmd.Flags().String("plan", "", "plan id")
	_ = travelTasksCmd.MarkFlagRequired("plan")
	travelAirportCmd.Flags().String("query", "", "airport query")
	_ = travelAirportCmd.MarkFlagRequired("query")
	travelFlightCmd.Flags().String("flight", "", "flight number")
	_ = travelFlightCmd.MarkFlagRequired("flight")
	travelCreateTripCmd.Flags().String("destination", "", "destination")
	travelCreateTripCmd.Flags().String("start-date", "", "start date")
	travelCreateTripCmd.Flags().String("end-date", "", "end date")
	// Named --trip-timezone (not --timezone) so the CLI's persistent --timezone
	// flag for output/formatting is not shadowed on this subcommand.
	travelCreateTripCmd.Flags().String("trip-timezone", "", "IANA timezone for the trip destination")
	travelDeleteTripCmd.Flags().String("trip", "", "trip id")
	travelCreatePlanCmd.Flags().String("trip", "", "trip id")
	travelCreatePlanCmd.Flags().String("name", "", "plan name")
	travelCreatePlanCmd.Flags().String("date", "", "plan date")
	travelUpdatePlanCmd.Flags().String("plan", "", "plan id")
	travelUpdatePlanCmd.Flags().String("name", "", "plan name")
	travelUpdatePlanCmd.Flags().String("date", "", "plan date")

	travelCmd.AddCommand(
		travelTripsCmd,
		travelCreateTripCmd,
		travelDeleteTripCmd,
		travelPlansCmd,
		travelCreatePlanCmd,
		travelUpdatePlanCmd,
		travelTasksCmd,
		travelAirportCmd,
		travelFlightCmd,
	)
}

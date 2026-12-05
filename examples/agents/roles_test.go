package main

import "testing"

// TestRoleRules is the table test for who may do what in a household.
func TestRoleRules(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name               string
		role               Role
		manageMembers      bool
		manageMoney        bool
		manageTasks        bool
		deleteHouse        bool
		completeAssigned   bool // kid completing a task assigned to them
		completeUnassigned bool
	}{
		{name: "owner does everything", role: RoleOwner, manageMembers: true, manageMoney: true, manageTasks: true, deleteHouse: true, completeAssigned: true, completeUnassigned: true},
		{name: "adult manages tasks and money but not members or delete", role: RoleAdult, manageMembers: false, manageMoney: true, manageTasks: true, deleteHouse: false, completeAssigned: true, completeUnassigned: true},
		{name: "kid only completes assigned tasks", role: RoleKid, manageMembers: false, manageMoney: false, manageTasks: false, deleteHouse: false, completeAssigned: true, completeUnassigned: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.role.CanManageMembers(); got != tt.manageMembers {
				t.Errorf("CanManageMembers() = %v, want %v", got, tt.manageMembers)
			}
			if got := tt.role.CanManageMoney(); got != tt.manageMoney {
				t.Errorf("CanManageMoney() = %v, want %v", got, tt.manageMoney)
			}
			if got := tt.role.CanManageTasks(); got != tt.manageTasks {
				t.Errorf("CanManageTasks() = %v, want %v", got, tt.manageTasks)
			}
			if got := tt.role.CanDeleteHousehold(); got != tt.deleteHouse {
				t.Errorf("CanDeleteHousehold() = %v, want %v", got, tt.deleteHouse)
			}
			if got := canComplete(tt.role, true); got != tt.completeAssigned {
				t.Errorf("canComplete(assigned) = %v, want %v", got, tt.completeAssigned)
			}
			if got := canComplete(tt.role, false); got != tt.completeUnassigned {
				t.Errorf("canComplete(unassigned) = %v, want %v", got, tt.completeUnassigned)
			}
		})
	}
}

func TestParseRecurrence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		kind string
		day  int
		err  bool
	}{
		{in: "every Monday", kind: "weekly", day: 1},
		{in: "every Sunday", kind: "weekly", day: 0},
		{in: "every Saturday", kind: "weekly", day: 6},
		{in: "on the 1st of each month", kind: "monthly", day: 1},
		{in: "on the 15th of each month", kind: "monthly", day: 15},
		{in: "every Someday", err: true},
		{in: "whenever", err: true},
	}
	for _, tt := range tests {
		kind, day, err := parseRecurrence(tt.in)
		if (err != nil) != tt.err {
			t.Errorf("parseRecurrence(%q) err = %v, want err=%v", tt.in, err, tt.err)
			continue
		}
		if err == nil && (kind != tt.kind || day != tt.day) {
			t.Errorf("parseRecurrence(%q) = (%q,%d), want (%q,%d)", tt.in, kind, day, tt.kind, tt.day)
		}
	}
}

func TestNextOccurrence(t *testing.T) {
	t.Parallel()
	// Monday 30 November 2026.
	monday := timeAt(2026, 11, 30)
	if got := nextOccurrence("weekly", 1, monday); got.Format("2006-01-02") != "2026-12-07" {
		t.Errorf("next weekly Monday after Mon Nov 30 = %s, want 2026-12-07", got.Format("2006-01-02"))
	}
	// The 1st of the month after 30 November is 1 December.
	if got := nextOccurrence("monthly", 1, monday); got.Format("2006-01-02") != "2026-12-01" {
		t.Errorf("next monthly 1st after Nov 30 = %s, want 2026-12-01", got.Format("2006-01-02"))
	}
}

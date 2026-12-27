package main

import (
	"testing"
	"time"
)

// Liu 2026-12-27: 规则集定时更新开关开着、间隔1440分钟，
// 上次更新却停在两天前——本地 .srs 使配置生成 type:local，
// 内核永不自动更新，应用层又没有调度器。ruleSetAutoDue
// 是新调度器的到期判定，逐项锁定。
func TestRuleSetAutoDue(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.Local)
	cases := []struct {
		name        string
		mtime       time.Time
		exists      bool
		autoUpdate  bool
		setEnabled  bool
		intervalMin int
		lastAttempt time.Time
		want        bool
	}{
		{"未到期", now.Add(-time.Hour), true, true, true, 1440, time.Time{}, false},
		{"刚到期", now.Add(-24 * time.Hour), true, true, true, 1440, time.Time{}, true},
		{"过期两天", now.Add(-48 * time.Hour), true, true, true, 1440, time.Time{}, true},
		{"文件缺失", time.Time{}, false, true, true, 1440, time.Time{}, true},
		{"开关关", now.Add(-48 * time.Hour), true, false, true, 1440, time.Time{}, false},
		{"开关关且文件缺失", time.Time{}, false, false, true, 1440, time.Time{}, false},
		{"该集禁用", now.Add(-48 * time.Hour), true, true, false, 1440, time.Time{}, false},
		{"退避内不重试", now.Add(-48 * time.Hour), true, true, true, 1440, now.Add(-10 * time.Minute), false},
		{"退避后重试", now.Add(-48 * time.Hour), true, true, true, 1440, now.Add(-31 * time.Minute), true},
		{"间隔下限15分钟未到期", now.Add(-10 * time.Minute), true, true, true, 1, time.Time{}, false},
		{"间隔下限15分钟到期", now.Add(-15 * time.Minute), true, true, true, 1, time.Time{}, true},
	}
	for _, c := range cases {
		got := ruleSetAutoDue(now, c.mtime, c.exists, c.autoUpdate,
			c.setEnabled, c.intervalMin, c.lastAttempt)
		if got != c.want {
			t.Errorf("%s: ruleSetAutoDue = %v, want %v", c.name, got, c.want)
		}
	}
}

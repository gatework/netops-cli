package netops

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	xterm "golang.org/x/term"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/term"
)

type backupStage uint8

const (
	backupLogin backupStage = iota
	backupSave
	backupCollect
	backupStore
)

type activeBackup struct {
	host  string
	stage backupStage
	since time.Time
}

type backupProgress struct {
	out       io.Writer
	width     int
	selected  int
	filtered  int
	parallel  int
	started   time.Time
	mu        sync.Mutex
	active    map[string]activeBackup
	succeeded int
	failed    int
	skipped   int
	pending   int
	painted   bool
	err       error
}

func newBackupProgress(out io.Writer, width, selected, filtered, parallel int, now time.Time) *backupProgress {
	return &backupProgress{out: out, width: width, selected: selected, filtered: filtered, parallel: min(selected, parallel), started: now, active: make(map[string]activeBackup)}
}

func (r Runtime) startBackupProgress(selected, filtered, parallel int) (*backupProgress, func() error) {
	f, ok := r.Err.(*os.File)
	if r.quiet || !ok || r.Environ["TERM"] == "dumb" || !xterm.IsTerminal(int(f.Fd())) {
		return nil, nil
	}
	width, height, err := xterm.GetSize(int(f.Fd()))
	if err != nil || width < 36 || height < 6 {
		return nil, nil
	}
	p := newBackupProgress(f, width, selected, filtered, parallel, time.Now())
	p.paint(time.Now())
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				p.paint(now)
			case <-stop:
				return
			}
		}
	}()
	return p, func() error {
		close(stop)
		<-done
		p.paint(time.Now())
		return p.err
	}
}

func (p *backupProgress) stage(dev device.Device, stage backupStage, now time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[dev.ID] = activeBackup{host: dev.Mgmt.String(), stage: stage, since: now}
}

func (p *backupProgress) finish(result batch.Result[config.Archived]) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.active, result.Device.ID)
	switch {
	case result.State == batch.StateSucceeded:
		p.succeeded++
	case result.State == batch.StateSkipped:
		p.skipped++
	case backupUnconfirmed(result):
		p.pending++
	default:
		p.failed++
	}
}

func backupUnconfirmed(row batch.Result[config.Archived]) bool {
	return slices.Contains(row.Codes, failure.CodeUnconfirmed) || slices.Contains(row.Codes, failure.CodeCancelled)
}

// backupDisplay supplies the optional per-stage observer and device events.
// Skipped rows were never dispatched, so batch reports them after the run.
type backupDisplay struct {
	stages *backupProgress
	events batch.Events[config.Archived]
	close  func([]batch.Result[config.Archived]) error
}

func (r Runtime) backupDisplay(ctx context.Context, selected, filtered, parallel int, details bool) backupDisplay {
	if r.quiet || selected+filtered == 0 {
		return backupDisplay{}
	}
	if details {
		stages, stop := r.startBackupProgress(selected, filtered, parallel)
		if stages == nil {
			return backupDisplay{events: batchEvents[config.Archived](r)}
		}
		return backupDisplay{stages: stages, events: batch.Events[config.Archived]{
			Started:  func(d device.Device) { stages.stage(d, backupLogin, time.Now()) },
			Finished: stages.finish,
		}, close: func(rows []batch.Result[config.Archived]) error {
			for _, row := range rows {
				if row.State == batch.StateSkipped {
					stages.finish(row)
				}
			}
			return stop()
		}}
	}
	p := term.NewBatchProgress(ctx, r.Err, r.Environ["TERM"] == "dumb")
	p.Begin("备份配置", selected+filtered)
	p.Skip(filtered)
	return backupDisplay{events: batch.Events[config.Archived]{
		Started: func(d device.Device) { p.Start(d.Mgmt) },
		Finished: func(row batch.Result[config.Archived]) {
			if row.State != batch.StateSucceeded && backupUnconfirmed(row) {
				p.Unconfirmed(row.Device.Mgmt)
			} else {
				p.Finish(row.Device.Mgmt, row.State == batch.StateSucceeded)
			}
		},
	}, close: func(rows []batch.Result[config.Archived]) error {
		var skipped int
		for _, row := range rows {
			if row.State == batch.StateSkipped {
				skipped++
			}
		}
		p.Skip(skipped)
		p.Close()
		return p.Err()
	}}
}

func (p *backupProgress) paint(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return
	}
	var frame strings.Builder
	if p.painted {
		frame.WriteString("\x1b[5A")
	}
	for _, line := range p.lines(now) {
		frame.WriteString("\r\x1b[2K")
		frame.WriteString(fitProgressLine(line, p.width-1))
		frame.WriteByte('\n')
	}
	_, p.err = io.WriteString(p.out, frame.String())
	p.painted = p.err == nil
}

func (p *backupProgress) lines(now time.Time) [5]string {
	done := p.succeeded + p.failed + p.skipped + p.pending
	total := p.selected + p.filtered
	pct := 100 * float64(done+p.filtered) / float64(max(1, total))
	var stages [4]int
	var longest activeBackup
	for _, task := range p.active {
		stages[task.stage]++
		if longest.host == "" || task.since.Before(longest.since) || task.since.Equal(longest.since) && task.host < longest.host {
			longest = task
		}
	}
	activity := fmt.Sprintf("登录 %d；配置采集 %d；排队 %d；并发 %d", stages[backupLogin], stages[backupCollect], max(0, p.selected-done-len(p.active)), p.parallel)
	if stages[backupSave]+stages[backupStore] > 0 {
		activity += fmt.Sprintf("；配置保存 %d；落盘 %d", stages[backupSave], stages[backupStore])
	}
	elapsed := fmt.Sprintf("已用 %.1f 秒", now.Sub(p.started).Seconds())
	if longest.host != "" {
		labels := [...]string{"登录", "保存配置", "采集配置", "写入备份"}
		elapsed += fmt.Sprintf("；最长阶段 %s %s %.0f 秒", longest.host, labels[longest.stage], max(0, now.Sub(longest.since).Seconds()))
	}
	title := "-- 当前进度 "
	return [5]string{
		title + strings.Repeat("-", max(0, p.width-1-term.Width(title))),
		fmt.Sprintf("备份配置：%d/%d（%.1f%%）", done+p.filtered, total, pct),
		fmt.Sprintf("成功 %d；失败 %d；跳过 %d；待核实 %d", p.succeeded, p.failed, p.filtered+p.skipped, p.pending),
		activity, elapsed,
	}
}

func fitProgressLine(line string, width int) string {
	for i, r := range line {
		width -= term.Width(string(r))
		if width < 0 {
			return line[:i]
		}
	}
	return line
}

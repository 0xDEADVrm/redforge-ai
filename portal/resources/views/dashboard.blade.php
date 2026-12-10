@extends('layouts.app')
@section('title', 'Overview')
@section('content')
<h1>Executive Overview</h1><p class="sub">Live posture from the REDFORGE engine. All figures are computed from recorded evidence.</p>
@php($sev = $o['findings_by_severity'] ?? [])
<div class="stats">
  <div class="stat"><span>Active engagements</span><b>{{ $o['active_engagements'] ?? 0 }}</b></div>
  <div class="stat"><span>Running tasks</span><b>{{ $o['running_tasks'] ?? 0 }}</b></div>
  <div class="stat"><span>Open findings</span><b>{{ array_sum($sev) }}</b></div>
  <div class="stat hot"><span>Critical + high</span><b>{{ ($sev['critical'] ?? 0) + ($sev['high'] ?? 0) }}</b></div>
  <div class="stat"><span>Validated</span><b>{{ $o['validated'] ?? 0 }}</b></div>
  <div class="stat"><span>CISA KEV</span><b>{{ $o['kev'] ?? 0 }}</b></div>
  <div class="stat {{ ($o['pending_approvals'] ?? 0) ? 'hot' : '' }}"><span>Pending approvals</span><b>{{ $o['pending_approvals'] ?? 0 }}</b></div>
</div>
<div class="grid2">
  <div class="panel"><h2>Findings by severity</h2><div class="pad">
    @php($max = max(1, max($sev ?: [0])))
    @foreach (['critical', 'high', 'medium', 'low', 'info'] as $s)
      <div class="row" style="margin:6px 0"><span style="width:70px">{{ $s }}</span><div class="bar" style="flex:1"><i style="width:{{ 100 * ($sev[$s] ?? 0) / $max }}%"></i></div><span style="width:30px;text-align:right">{{ $sev[$s] ?? 0 }}</span></div>
    @endforeach
  </div></div>
  <div class="panel"><h2>Recent missions</h2>
    <table><tr><th>Mission</th><th>Status</th><th>Created</th></tr>
    @forelse ($missions as $m)
      <tr><td><a href="{{ route('missions.show', $m['id']) }}">{{ $m['name'] }}</a></td><td>@include('partials.badge', ['v' => $m['status']])</td><td class="muted">{{ \Illuminate\Support\Carbon::parse($m['created_at'])->diffForHumans() }}</td></tr>
    @empty <tr><td colspan="3" class="muted">No missions yet.</td></tr> @endforelse
    </table>
  </div>
</div>
<div class="panel"><h2>Top risks</h2>
  <table><tr><th>Risk</th><th>Severity</th><th>Finding</th><th>Status</th></tr>
  @forelse ($o['top_risks'] ?? [] as $f)
    <tr><td class="red"><b>{{ $f['risk_score'] ?? '—' }}</b></td><td>@include('partials.badge', ['v' => $f['severity']])</td>
    <td><a href="{{ route('findings.show', $f['id']) }}">{{ $f['title'] }}</a></td><td>@include('partials.badge', ['v' => $f['status']])</td></tr>
  @empty <tr><td colspan="4" class="muted">No findings recorded.</td></tr> @endforelse
  </table>
</div>
@endsection

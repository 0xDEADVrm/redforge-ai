@extends('layouts.app')
@section('title', $m['name'])
@section('content')
<div class="row"><h1>{{ $m['name'] }}</h1>@include('partials.badge', ['v' => $m['status']])
  <div class="row right">
    @foreach (['start' => $m['status'] === 'planned', 'resume' => in_array($m['status'], ['running', 'awaiting_approval', 'failed']), 'cancel' => in_array($m['status'], ['planned', 'running', 'awaiting_approval'])] as $act => $show)
      @if ($show)<form method="post" action="{{ route('missions.control', [$m['id'], $act]) }}">@csrf<button class="btn {{ $act === 'start' ? '' : 'ghost' }} sm">{{ ucfirst($act) }}</button></form>@endif
    @endforeach
    <a class="btn ghost sm" href="{{ route('missions.analyst', $m['id']) }}">Ask analyst</a>
    <form method="post" action="{{ route('missions.report', $m['id']) }}">@csrf<button class="btn ghost sm">Generate report</button></form>
  </div>
</div>
<p class="sub">{{ $m['objective'] ?: 'No objective recorded.' }}</p>
@if ($m['status'] === 'awaiting_approval')<p class="notice">This mission is waiting for a human decision. <a href="{{ route('approvals.index') }}">Review approvals →</a></p>@endif

<div class="panel"><h2>Task graph ({{ count($tasks) }})</h2><table>
<tr><th>Phase</th><th>Agent</th><th>Action</th><th>Status</th><th>Attempts</th><th>Detail</th><th></th></tr>
@foreach (collect($tasks)->sortBy('phase') as $t)
<tr><td class="muted">{{ $t['phase'] }}</td><td>{{ $t['agent'] }}</td><td class="mono">{{ $t['action'] }}</td><td>@include('partials.badge', ['v' => $t['status']])</td>
<td>{{ $t['attempts'] }}/{{ $t['max_attempts'] }}</td>
<td class="muted" style="max-width:420px">
  @if ($t['error']) <span class="red">{{ \Illuminate\Support\Str::limit($t['error'], 160) }}</span>
  @elseif ($t['status'] === 'skipped') {{ $t['result']['skip_reason'] ?? $t['rationale'] }}
  @else {{ $t['rationale'] }} @endif
  @if (!empty($t['result']['unavailable'])) <div>unavailable: <span class="mono">{{ implode(', ', array_map(fn ($u) => is_array($u) ? ($u['integration'] ?? json_encode($u)) : $u, $t['result']['unavailable'])) }}</span></div>@endif
</td>
<td>@if (in_array($t['status'], ['failed', 'partial', 'cancelled']))<form method="post" action="{{ route('missions.retry', [$m['id'], $t['id']]) }}">@csrf<button class="btn ghost sm">Retry</button></form>@endif</td></tr>
@endforeach
</table></div>

<div class="grid2">
  <div class="panel"><h2>Findings ({{ count($findings) }})</h2><table><tr><th>Risk</th><th>Sev</th><th>Finding</th></tr>
  @forelse (collect($findings)->sortByDesc('risk_score')->take(25) as $f)
    <tr><td class="red">{{ $f['risk_score'] ?? '—' }}</td><td>@include('partials.badge', ['v' => $f['severity']])</td><td><a href="{{ route('findings.show', $f['id']) }}">{{ $f['title'] }}</a></td></tr>
  @empty <tr><td colspan="3" class="muted">No findings.</td></tr> @endforelse
  </table>@if (count($findings) > 25)<div class="pad"><a href="{{ route('findings.index', ['mission_id' => $m['id']]) }}">All findings →</a></div>@endif</div>
  <div class="panel"><h2>Reports</h2><table>
  @forelse ($reports as $r)
    @php($name = is_array($r) ? ($r['name'] ?? '') : $r)
    <tr><td class="mono"><a href="{{ route('missions.report.download', [$m['id'], $name]) }}">{{ $name }}</a></td></tr>
  @empty <tr><td class="muted">No reports yet. Generate one above.</td></tr> @endforelse
  </table></div>
</div>
@endsection

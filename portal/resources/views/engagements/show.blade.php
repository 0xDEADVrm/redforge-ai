@extends('layouts.app')
@section('title', $e['name'])
@section('content')
<div class="row"><h1>{{ $e['name'] }}</h1>@include('partials.badge', ['v' => $e['status']])</div>
<p class="sub">{{ $e['client'] }} · {{ $e['authorization_ref'] }}</p>
<div class="grid2">
  <div class="panel"><h2>Authorisation</h2><div class="pad"><dl class="kv">
    <dt>Authorised contact</dt><dd>{{ $e['authorized_contact'] }}</dd>
    <dt>Window</dt><dd class="mono">{{ $e['starts_at'] }}<br>{{ $e['ends_at'] }}</dd>
    <dt>Active recon</dt><dd>{{ $e['allow_active_recon'] ? 'permitted' : 'not permitted' }}</dd>
    <dt>Active validation</dt><dd>{{ $e['allow_active_validation'] ? 'permitted (per-action human approval)' : 'not permitted' }}</dd>
    <dt>Rate limit</dt><dd>{{ $e['rate_limit_rps'] }} req/s</dd>
    <dt>Created by</dt><dd>{{ $e['created_by'] }}</dd>
    <dt>Approved by</dt><dd>{{ $e['approved_by'] ?? '—' }}</dd>
    <dt>RoE document</dt><dd class="mono">{{ $e['authorization_doc_sha256'] ?? 'not uploaded' }}</dd>
  </dl>
  @if ($e['status'] === 'draft')
    <form method="post" action="{{ route('engagements.decide', $e['id']) }}" style="margin-top:14px">@csrf
      <label>Comment</label><input name="comment" placeholder="e.g. RoE signed by client CISO">
      <div class="row" style="margin-top:10px"><button class="btn" name="approve" value="1">Approve</button><button class="btn ghost" name="approve" value="0">Reject</button></div>
      <p class="muted" style="font-size:12px">The engagement creator cannot approve it (two-person rule, enforced by the API).</p>
    </form>
  @endif
  </div></div>
  <div class="panel"><h2>Scope</h2>
    <table><tr><th>Kind</th><th>Value</th><th>Criticality</th><th></th></tr>
    @foreach ($e['scope'] ?? [] as $s)
      <tr><td>{{ $s['kind'] }}</td><td class="mono">{{ $s['value'] }}</td><td>{{ $s['criticality'] }}</td><td>@if ($s['excluded'])<span class="b failed">excluded</span>@endif</td></tr>
    @endforeach
    </table>
    <form class="pad" method="post" action="{{ route('engagements.check-scope', $e['id']) }}">@csrf
      <label>Check targets against scope</label>
      <div class="row"><input name="targets" placeholder="host.example.com 10.0.0.5" style="flex:1"><button class="btn ghost">Check</button></div>
      @foreach (session('scope_check', []) as $r)
        <div class="row mono" style="margin-top:6px">@include('partials.badge', ['v' => $r['allowed'] ? 'ok' : 'rejected']) {{ $r['target'] }} <span class="muted">{{ $r['reason'] ?? '' }}</span></div>
      @endforeach
    </form>
  </div>
</div>
<div class="panel"><h2>Capabilities</h2>
  <p class="pad muted" style="margin:0;font-size:12px">Fine-grained switches inside the authorised action classes. They never bypass scope, the authorisation window or human approval.
  @if ($e['status'] === 'approved') Approved: you can switch capabilities off; enabling more needs a new draft and approval.@endif</p>
  <table><tr><th></th><th>Capability</th><th>Class</th><th>Detail</th><th></th></tr>
  @foreach ($e['capabilities_effective'] ?? [] as $key => $c)
    <tr>
      <td>@include('partials.badge', ['v' => $c['enabled'] ? 'enabled' : 'off'])</td>
      <td>{{ $c['label'] }}@unless ($c['default'])<span class="muted"> · opt-in</span>@endunless</td>
      <td class="muted">{{ str_replace('_', ' ', $c['action_class']) }}@if ($c['blocked_by_class']) <span class="muted">(class not authorised)</span>@endif</td>
      <td class="muted" style="font-size:12px">{{ $c['description'] }}</td>
      <td>
        @if (in_array($e['status'], ['draft', 'approved'], true) && $c['enabled'])
          <form method="post" action="{{ route('engagements.capabilities', $e['id']) }}" class="row">@csrf
            <input type="hidden" name="key" value="{{ $key }}"><input type="hidden" name="enable" value="0">
            <input name="reason" placeholder="reason" required minlength="3" maxlength="500" style="width:140px">
            <button class="btn ghost sm">Disable</button></form>
        @elseif ($e['status'] === 'draft' && !$c['setting'])
          <form method="post" action="{{ route('engagements.capabilities', $e['id']) }}" class="row">@csrf
            <input type="hidden" name="key" value="{{ $key }}"><input type="hidden" name="enable" value="1">
            <input name="reason" placeholder="reason" required minlength="3" maxlength="500" style="width:140px">
            <button class="btn ghost sm">Enable</button></form>
        @endif
      </td>
    </tr>
  @endforeach
  </table>
</div>
<div class="panel"><h2>Missions</h2><table><tr><th>Mission</th><th>Status</th><th>Created</th></tr>
@forelse ($missions as $m)
  <tr><td><a href="{{ route('missions.show', $m['id']) }}">{{ $m['name'] }}</a></td><td>@include('partials.badge', ['v' => $m['status']])</td><td class="mono muted">{{ $m['created_at'] }}</td></tr>
@empty <tr><td colspan="3" class="muted">No missions.</td></tr> @endforelse
</table></div>
@endsection

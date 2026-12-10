@extends('layouts.app')
@section('title', $f['title'])
@section('content')
<div class="row">@include('partials.badge', ['v' => $f['severity']]) @include('partials.badge', ['v' => $f['status']])</div>
<h1 style="margin-top:8px">{{ $f['title'] }}</h1>
<p class="sub mono">{{ $f['target'] }} · risk {{ $f['risk_score'] ?? '—' }} · confidence {{ round(($f['confidence'] ?? 0) * 100) }}%</p>
<div class="grid2">
  <div class="panel"><h2>Description</h2><div class="pad"><pre>{{ $f['description'] }}</pre></div>
    <h2>Remediation</h2><div class="pad"><pre>{{ $f['remediation'] ?: '—' }}</pre></div></div>
  <div class="panel"><h2>Intelligence</h2><div class="pad"><dl class="kv">
    <dt>Category</dt><dd>{{ $f['category'] }}</dd>
    <dt>Source</dt><dd class="mono">{{ $f['source_agent'] }} / {{ $f['tool'] }}</dd>
    <dt>Corroborated by</dt><dd>{{ implode(', ', $f['corroborated_by'] ?? []) ?: '—' }}</dd>
    <dt>CVE</dt><dd class="mono">{{ implode(', ', $f['cve_ids'] ?? []) ?: '—' }}</dd>
    <dt>CWE</dt><dd class="mono">{{ implode(', ', $f['cwe_ids'] ?? []) ?: '—' }}</dd>
    <dt>CVSS / EPSS</dt><dd>{{ $f['cvss'] ?? '—' }} / {{ $f['epss'] ?? '—' }}</dd>
    <dt>CISA KEV</dt><dd>{{ !empty($f['kev']) ? 'listed' : 'no' }}</dd>
    <dt>ATT&amp;CK</dt><dd class="mono">{{ implode(', ', $f['attack_techniques'] ?? []) ?: '—' }}</dd>
    <dt>Risk rationale</dt><dd><pre class="muted">{{ is_array($f['risk_rationale'] ?? null) ? json_encode($f['risk_rationale'], JSON_PRETTY_PRINT) : ($f['risk_rationale'] ?? '—') }}</pre></dd>
  </dl></div></div>
</div>
<div class="panel"><h2>Evidence ({{ count($f['evidence'] ?? []) }})</h2><table><tr><th>Tool</th><th>Command</th><th>SHA-256</th><th>Captured</th></tr>
@forelse ($f['evidence'] ?? [] as $ev)
<tr><td class="mono">{{ $ev['agent'] }} / {{ $ev['tool'] }}</td><td class="mono">{{ \Illuminate\Support\Str::limit($ev['command'] ?? '', 90) }}</td><td class="mono muted">{{ $ev['sha256'] }}</td><td class="mono muted">{{ $ev['created_at'] ?? '' }}</td></tr>
@empty <tr><td colspan="4" class="muted">No evidence attached.</td></tr> @endforelse
</table></div>
@endsection

@extends('layouts.app')
@section('title', 'Approvals')
@section('content')
<h1>Approvals</h1><p class="sub">Active validation runs only against the exact targets approved here. The mission's creator cannot approve its own validation.</p>
@forelse (collect($approvals)->sortByDesc(fn ($a) => $a['status'] === 'pending') as $a)
<div class="panel">
  <h2 class="row">{{ $a['action'] }} <span class="muted" style="text-transform:none;letter-spacing:0">· {{ $a['action_class'] }} · requested by {{ $a['requested_by'] }}</span> <span class="right">@include('partials.badge', ['v' => $a['status']])</span></h2>
  <div class="pad">
    <p style="margin-top:0">{{ $a['justification'] }}</p>
    <div class="muted" style="font-size:12px">Targets ({{ count($a['targets']) }})</div>
    <div class="mono">@foreach ($a['targets'] as $t)<div>{{ $t }}</div>@endforeach</div>
    <p class="muted" style="font-size:12px">Mission <a href="{{ route('missions.show', $a['mission_id']) }}">{{ $a['mission_id'] }}</a></p>
    @if ($a['status'] === 'pending')
    <form method="post" action="{{ route('approvals.decide', $a['id']) }}">@csrf
      <label>Comment</label><input name="comment" placeholder="Reason for the decision">
      <div class="row" style="margin-top:10px"><button class="btn" name="approve" value="1">Approve exact targets</button><button class="btn ghost" name="approve" value="0">Reject</button></div>
    </form>
    @else
      <p class="muted">Decided by {{ $a['decided_by'] ?? '—' }} at {{ $a['decided_at'] ?? '—' }}. {{ $a['comment'] }}</p>
    @endif
  </div>
</div>
@empty <div class="panel pad muted">No approval requests.</div> @endforelse
@endsection

@extends('layouts.app')
@section('title', 'New mission')
@section('content')
<h1>New mission</h1><p class="sub">Only approved engagements are listed. The orchestrator plans tasks from the engagement's scope and permissions.</p>
<form class="panel pad" method="post" action="{{ route('missions.store') }}" style="max-width:720px">@csrf
  <label>Engagement</label>
  <select name="engagement_id" required>
    @forelse ($engagements as $e)<option value="{{ $e['id'] }}" @selected(old('engagement_id') === $e['id'])>{{ $e['client'] }} · {{ $e['name'] }}</option>
    @empty <option value="">No approved engagements</option> @endforelse
  </select>
  <label>Name</label><input name="name" value="{{ old('name') }}" required maxlength="200">
  <label>Objective</label><textarea name="objective" rows="2">{{ old('objective') }}</textarea>
  <label>Options (JSON, optional)</label>
  <textarea name="options" rows="4" class="mono" placeholder='{"network_recon": {"top_ports": 100}}'>{{ old('options') }}</textarea>
  <p style="margin-top:14px"><button class="btn">Create mission</button></p>
</form>
@endsection

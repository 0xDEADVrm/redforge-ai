<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>@yield('title', 'Portal') · REDFORGE AI</title>
<link rel="stylesheet" href="{{ asset('css/portal.css') }}">
</head>
<body>
@php($user = session('redforge.user'))
<div class="shell">
  <nav class="side">
    <div class="brand"><b>REDFORGE AI</b><small>OPERATIONS PORTAL</small></div>
    @foreach ([
      'dashboard' => 'Overview', 'engagements.index' => 'Engagements', 'missions.index' => 'Missions',
      'findings.index' => 'Findings', 'approvals.index' => 'Approvals', 'agents.index' => 'Agents & Tools', 'audit.index' => 'Audit Log',
    ] as $route => $label)
      @continue($route === 'audit.index' && ! in_array($user['role'] ?? '', ['admin', 'approver'], true))
      <a href="{{ route($route) }}" class="{{ request()->routeIs(str_replace('.index', '.*', $route)) ? 'on' : '' }}">{{ $label }}</a>
    @endforeach
    <div class="who">
      {{ $user['username'] ?? '' }} · <span class="red">{{ $user['role'] ?? '' }}</span>
      <form method="post" action="{{ route('logout') }}" style="margin-top:6px">@csrf<button class="btn ghost sm">Sign out</button></form>
    </div>
  </nav>
  <main class="main">
    @if (session('status'))<div class="flash ok">{{ session('status') }}</div>@endif
    @if ($errors->any())<div class="flash err">@foreach ($errors->all() as $e)<div>{{ $e }}</div>@endforeach</div>@endif
    @yield('content')
  </main>
</div>
</body>
</html>

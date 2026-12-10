<?php

namespace App\Http\Controllers;

use App\Services\RedforgeClient;

class DashboardController extends Controller
{
    public function __invoke(RedforgeClient $api)
    {
        return view('dashboard', [
            'o' => $api->get('/api/overview'),
            'missions' => array_slice($api->get('/api/missions'), 0, 8),
        ]);
    }
}

<?php

return [
    // Base URL of the REDFORGE FastAPI backend (inside Docker Compose: http://api:8000).
    'api_url' => rtrim(env('REDFORGE_API_URL', 'http://localhost:8000'), '/'),
    'timeout' => (int) env('REDFORGE_API_TIMEOUT', 30),
];

# wordpress-api-token-curl
# 1. create token CURL
```
curl --location 'http://localhost/wordpress/wp-json/custom/v1/token?username=admin&password=admin%40007_999' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJpYXQiOjE3NjQwMDc3OTIsImV4cCI6MTc2NDAxMTM5Mn0.tkFl8jI7tIOEOsxf5NQzuhu7uE5-F0KLFCa6VYzTmDI' \
--data '{
    "title": "My New Post",
    "content": "This is the post content",
    "status": "publish"
}'
```
# 2. create post CURL with token
```
curl --location 'http://localhost/wordpress/wp-json/custom/v1/create-post' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJpYXQiOjE3NjQwMDc3OTIsImV4cCI6MTc2NDAxMTM5Mn0.tkFl8jI7tIOEOsxf5NQzuhu7uE5-F0KLFCa6VYzTmDI' \
--data '{
    "title": "My New Post",
    "content": "This is the post content",
    "status": "publish"
}'
```

=====================================================
# function.php

```
// Base64URL encode/decode for JWT compatibility
function base64url_encode($data) {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode($data) {
    $pad = 4 - (strlen($data) % 4);
    if ($pad < 4) $data .= str_repeat('=', $pad);
    return base64_decode(strtr($data, '-_', '+/'));
}

// Secret key for JWT (change this)
function get_jwt_secret() {
    return 'YOUR_SUPER_SECRET_KEY_CHANGE_THIS';
}

/*
|--------------------------------------------------------------------------
| 1. ROUTE: Create token
|--------------------------------------------------------------------------
*/
add_action('rest_api_init', function () {
    register_rest_route('custom/v1', '/token', [
        'methods'  => 'POST',
        'callback' => 'generate_custom_token',
        'permission_callback' => '__return_true'
    ]);
});

function generate_custom_token(WP_REST_Request $request)
{
    $username = sanitize_text_field($request->get_param('username'));
    $password = sanitize_text_field($request->get_param('password'));

    $user = wp_authenticate($username, $password);

    if (is_wp_error($user)) {
        return new WP_REST_Response(['error' => 'Invalid credentials'], 401);
    }

    $token = create_custom_jwt_token($user->ID);

    return [
        'token' => $token,
        'user_id' => $user->ID,
        'user_email' => $user->user_email,
        'user_nicename' => $user->user_nicename,
        'user_display_name' => $user->display_name
    ];
}

/*
|--------------------------------------------------------------------------
| 2. TOKEN CREATION
|--------------------------------------------------------------------------
*/
function create_custom_jwt_token($user_id)
{
    $secret = get_jwt_secret();

    $header = base64url_encode(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
    $payload = base64url_encode(json_encode([
        'user_id' => $user_id,
        'iat' => time(),
        'exp' => time() + 3600 // 1 hour expiry
    ]));

    $signature = hash_hmac('sha256', "$header.$payload", $secret, true);
    $signature = base64url_encode($signature);

    return "$header.$payload.$signature";
}

/*
|--------------------------------------------------------------------------
| 3. AUTH MIDDLEWARE — validate Bearer token
|--------------------------------------------------------------------------
*/
add_action('rest_api_init', function () {
    register_rest_route('custom/v1', '/protected', [
        'methods'  => 'GET',
        'callback' => 'custom_protected_route',
        'permission_callback' => 'validate_bearer_token'
    ]);

    register_rest_route('custom/v1', '/create-post', [
        'methods'  => 'POST',
        'callback' => 'custom_create_post',
        'permission_callback' => 'validate_bearer_token'
    ]);
});

function validate_bearer_token(WP_REST_Request $request)
{
    $auth = $request->get_header('authorization');

    if (!$auth || !preg_match('/Bearer\s(.*)/', $auth, $matches)) {
        return new WP_Error('missing_token', 'Bearer token missing', ['status' => 403]);
    }

    $token = $matches[1];
    $secret = get_jwt_secret();

    // Split token
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return new WP_Error('invalid_token', 'Malformed token', ['status' => 403]);
    }

    list($header, $payload, $signature) = $parts;

    // Validate signature
    $check = base64url_encode(hash_hmac('sha256', "$header.$payload", $secret, true));
    if ($signature !== $check) {
        return new WP_Error('invalid_token', 'Invalid token signature', ['status' => 403]);
    }

    // Validate expiry
    $data = json_decode(base64url_decode($payload), true);
    if (!$data || !isset($data['exp']) || time() > $data['exp']) {
        return new WP_Error('expired_token', 'Token expired', ['status' => 403]);
    }

    // Log the user in
    wp_set_current_user($data['user_id']);

    return true;
}

/*
|--------------------------------------------------------------------------
| 4. PROTECTED ROUTE
|--------------------------------------------------------------------------


curl --location 'http://localhost/wordpress/wp-json/custom/v1/protected' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJpYXQiOjE3NjQwMDc3OTIsImV4cCI6MTc2NDAxMTM5Mn0.tkFl8jI7tIOEOsxf5NQzuhu7uE5-F0KLFCa6VYzTmDI'

*/
function custom_protected_route()
{
    $user = wp_get_current_user();

    return [
        'status'  => 'success',
        'message' => 'Protected data accessed!',
        'user'    => [
            'id'       => $user->ID,
            'username' => $user->user_login,
            'email'    => $user->user_email
        ]
    ];
}

/*
|--------------------------------------------------------------------------
| 5. CREATE POST ROUTE
|--------------------------------------------------------------------------





curl --location 'http://localhost/wordpress/wp-json/custom/v1/create-post' \
--header 'Content-Type: application/json' \
--header 'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJpYXQiOjE3NjQwMDc3OTIsImV4cCI6MTc2NDAxMTM5Mn0.tkFl8jI7tIOEOsxf5NQzuhu7uE5-F0KLFCa6VYzTmDI' \
--data '{
    "title": "My New Post",
    "content": "This is the post content",
    "status": "publish"
}'






*/
function custom_create_post(WP_REST_Request $request)
{
    $user = wp_get_current_user();

    $title   = sanitize_text_field($request->get_param('title'));
    $content = sanitize_textarea_field($request->get_param('content'));
    $status  = sanitize_text_field($request->get_param('status')) ?: 'draft';

    if (empty($title) || empty($content)) {
        return new WP_REST_Response(['error' => 'Title and content are required'], 400);
    }

    $post_id = wp_insert_post([
        'post_title'   => $title,
        'post_content' => $content,
        'post_status'  => $status,
        'post_author'  => $user->ID,
        'post_type'    => 'post'
    ]);

    if (is_wp_error($post_id)) {
        return new WP_REST_Response(['error' => 'Failed to create post'], 500);
    }

    return [
        'status'  => 'success',
        'message' => 'Post created successfully',
        'post_id' => $post_id
    ];
}
```

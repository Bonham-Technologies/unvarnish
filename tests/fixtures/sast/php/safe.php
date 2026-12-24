<?php
// The safe form of each flaw: no rule may report any line. The marks say what each covers.

const API_URL = 'https://api.example.com';

function users(PDO $pdo, mysqli $link): void
{
    $statement = $pdo->prepare('SELECT * FROM users WHERE name = ?'); // SAFE sql-injection
    $statement->execute([$_GET['name']]); // SAFE sql-injection
    $limit = (int) $_GET['limit'];
    $pdo->query("SELECT * FROM users LIMIT $limit"); // SAFE sql-injection
    $id = intval($_POST['id']);
    mysqli_query($link, 'SELECT * FROM users WHERE id = ' . $id); // SAFE sql-injection
    $pdo->query('SELECT * FROM users WHERE name = ' . $pdo->quote($_GET['name'])); // SAFE sql-injection
    $wpdb->get_results($wpdb->prepare('SELECT * FROM posts WHERE author = %s', $_GET['author'])); // SAFE sql-injection
    $order = $_GET['order'];
    if (!in_array($order, ['asc', 'desc'], true)) {
        exit('bad order');
    }
    $pdo->query('SELECT * FROM users ORDER BY name ' . $order); // SAFE sql-injection
}

class OrderController
{
    public function index(Request $request)
    {
        DB::select('SELECT * FROM orders WHERE status = ?', [$request->input('status')]); // SAFE sql-injection
        return Order::query()->where('status', $request->input('status'))->get(); // SAFE sql-injection
    }
}

function convert(): void
{
    exec('convert ' . escapeshellarg($_POST['file']) . ' out.png'); // SAFE command-injection
    proc_open(['convert', $_POST['file'], 'out.png'], [], $pipes); // SAFE command-injection
}

function calc(): void
{
    json_decode($_GET['expr']); // SAFE code-injection
    eval('$total = 1 + 1;'); // SAFE code-injection
}

function load(): void
{
    json_decode($_POST['state'], true); // SAFE unsafe-deserialization
    unserialize($_POST['state'], ['allowed_classes' => false]); // SAFE unsafe-deserialization
}

function files(): void
{
    readfile('/srv/files/' . basename($_GET['name'])); // SAFE path-traversal
    file_get_contents('https://api.example.com/users/' . urlencode($_GET['name'])); // SAFE path-traversal
    $target = realpath('/srv/files/' . $_GET['name']);
    if ($target === false || !str_starts_with($target, '/srv/files/')) {
        exit('not found');
    }
    readfile($target); // SAFE path-traversal
}

function fetch($client): void
{
    $name = urlencode($_GET['name']);
    curl_init('https://api.example.com/users/' . $name); // SAFE ssrf
    curl_init("https://api.example.com/users/$name"); // SAFE ssrf
    $client->get(API_URL . '/users/' . $name); // SAFE ssrf
    $url = $_GET['url'];
    if (!in_array(parse_url($url, PHP_URL_HOST), ['api.example.com'], true)) {
        exit('host not allowed');
    }
    $client->get($url); // SAFE ssrf
}

function verified($curl): void
{
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true); // SAFE tls-verification-off
    curl_setopt($curl, CURLOPT_SSL_VERIFYHOST, 2); // SAFE tls-verification-off
    new Client(['verify' => '/etc/ssl/ca.pem']); // SAFE tls-verification-off
}

function store(string $password, string $body): string
{
    md5($body); // SAFE weak-password-hash
    hash('sha256', $password); // SAFE weak-password-hash
    return password_hash($password, PASSWORD_DEFAULT); // SAFE weak-password-hash
}

function upload(Request $request, $pdo, $em): void
{
    file_get_contents($_FILES['report']['tmp_name']); // SAFE path-traversal
    $saved = $request->file('report')->store('reports');
    file_get_contents($saved); // SAFE path-traversal
    $page = $request->query->getInt('page');
    $em->createQuery("SELECT u FROM User u WHERE u.page = " . $page); // SAFE sql-injection
    $owner = $request->user()->id;
    $pdo->query("SELECT * FROM reports WHERE owner = $owner"); // SAFE sql-injection
}

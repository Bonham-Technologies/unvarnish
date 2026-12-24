<?php
// Deliberately flawed: every line marked as a flaw must be reported by the named rule.

function users(PDO $pdo, mysqli $link): void
{
    $name = $_GET['name'];
    $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'"); // FLAW sql-injection
    $pdo->query("SELECT * FROM users WHERE name = '$name'"); // FLAW sql-injection
    mysqli_query($link, "SELECT * FROM users WHERE id = " . $_POST['id']); // FLAW sql-injection
    $sql = sprintf("DELETE FROM users WHERE name = '%s'", $_COOKIE['name']);
    $pdo->exec($sql); // FLAW sql-injection
    $wpdb->get_results("SELECT * FROM posts WHERE author = '" . filter_input(INPUT_GET, 'author') . "'"); // FLAW sql-injection
}

class OrderController
{
    public function index(Request $request)
    {
        DB::select("SELECT * FROM orders WHERE status = '" . $request->input('status') . "'"); // FLAW sql-injection
        return Order::query()->orderByRaw($request->query('sort'))->get(); // FLAW sql-injection
    }

    public function show(Request $request)
    {
        return response()->download('/srv/files/' . $request->input('name')); // FLAW path-traversal
    }
}

function convert(): void
{
    $file = $_POST['file'];
    exec("convert $file out.png"); // FLAW command-injection
    system('convert ' . $file . ' out.png'); // FLAW command-injection
    echo shell_exec('file ' . $_GET['name']); // FLAW command-injection
    echo `convert $file out.png`; // FLAW command-injection
}

function calc(): void
{
    eval('$total = ' . $_GET['expr'] . ';'); // FLAW code-injection
}

function load(): void
{
    unserialize($_COOKIE['profile']); // FLAW unsafe-deserialization
    unserialize(base64_decode($_POST['state'])); // FLAW unsafe-deserialization
}

function files(): void
{
    readfile('/srv/files/' . $_GET['name']); // FLAW path-traversal
    $handle = fopen("/srv/files/{$_GET['name']}", 'r'); // FLAW path-traversal
    include 'pages/' . $_GET['page'] . '.php'; // FLAW path-traversal
}

function fetch($client): void
{
    $curl = curl_init($_GET['url']); // FLAW ssrf
    curl_setopt($curl, CURLOPT_URL, 'http://' . $_GET['host'] . '/status'); // FLAW ssrf
    $client->request('GET', $_GET['url']); // FLAW ssrf
    Http::get($_GET['url']); // FLAW ssrf
}

function unverified($curl): void
{
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false); // FLAW tls-verification-off
    curl_setopt($curl, CURLOPT_SSL_VERIFYHOST, 0); // FLAW tls-verification-off
    new Client(['verify' => false]); // FLAW tls-verification-off
    stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]); // FLAW tls-verification-off
}

function store(string $password, string $salt): string
{
    md5($password); // FLAW weak-password-hash
    hash('sha1', $salt . $password); // FLAW weak-password-hash
    return sha1($_POST['password']); // FLAW weak-password-hash
}

function shorthand(Request $request, $pdo): void
{
    $pdo->query("SELECT * FROM users WHERE name = '" . $request->name . "'"); // FLAW sql-injection
}

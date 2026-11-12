# Insecure Defaults: Examples and Counter-Examples

Treat these snippets as review candidates and controls. Verify reachability, deployed configuration, surrounding checks, and concrete impact before reporting; a pattern label is not a severity assignment.

## Fallback Secrets

### Candidate Fallbacks to Investigate

```python
# src/auth/jwt.py
SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-123')
# App runs with known secret if SECRET_KEY is missing. Attacker forges tokens.
```

```javascript
// config/database.js
const DB_PASSWORD = process.env.DB_PASSWORD || 'admin123';
// The client falls back to a known password. Confirm the database accepts it
// and that the missing-variable configuration is reachable.
```

```ruby
# config/secrets.rb
Rails.application.credentials.secret_key_base =
  ENV.fetch('SECRET_KEY_BASE', 'fallback-secret-base')
# Rails session encryption uses weak known key as fallback.
```

### Missing-Value Rejection Controls

```python
SECRET_KEY = os.environ['SECRET_KEY']  # Raises KeyError if missing - fail-secure
```

```javascript
if (!process.env.DB_PASSWORD) {
  throw new Error('DB_PASSWORD environment variable required');
}
```

## Default Credentials

### Review Candidates

```python
def bootstrap_admin():
    if not User.query.filter_by(role='admin').first():
        admin = User(username='admin', password=hash_password('admin123'), role='admin')
        db.session.add(admin)
# Default admin account created on first run with known credentials.
```

### Safer Behavior to Verify

```python
def bootstrap_admin():
    username = os.environ['ADMIN_USERNAME']  # Crashes if not configured
    password = os.environ['ADMIN_PASSWORD']
```

## Fail-Open Security

### Review Candidates

```python
# Default is no authentication
REQUIRE_AUTH = os.getenv('REQUIRE_AUTH', 'false').lower() == 'true'
```

```javascript
// Default allows requests from any origin
const allowedOrigins = process.env.ALLOWED_ORIGINS || '*';
app.use(cors({ origin: allowedOrigins }));
```

```python
# Debug mode default - stack traces leak info in production
DEBUG = os.getenv('DEBUG', 'true').lower() != 'false'
```

### Safer Behavior to Verify

```python
REQUIRE_AUTH = os.getenv('REQUIRE_AUTH', 'true').lower() == 'true'  # Default: true
```

## Weak Crypto

### Review Candidates

```python
# MD5 for password hashing
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
```

```java
// DES with ECB mode
Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
```

### Non-Security Use Control

```python
# MD5 for non-security cache key
def cache_key(data):
    return hashlib.md5(data.encode()).hexdigest()  # OK - just cache lookup
```

## Permissive Access

### Review Candidates

```python
fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o666)  # Requested mode; actual permissions depend on umask and existing file state
```

```python
response.headers['Access-Control-Allow-Origin'] = '*'
response.headers['Access-Control-Allow-Credentials'] = 'true'
# Browsers reject wildcard origins for credentialed reads. This combination
# does not by itself permit credential theft; verify actual browser access
# and whether unauthenticated data is unintentionally exposed.
```

## Debug Features

### Review Candidates

```python
@app.errorhandler(Exception)
def handle_error(error):
    return jsonify({
        'error': str(error),
        'traceback': traceback.format_exc()  # Leaks internal paths
    }), 500
```

```javascript
const server = new ApolloServer({
  introspection: true,   // Schema discovery; may be intended, assess actual exposure
  playground: true
});
```

### Safer Behavior to Verify

```python
@app.errorhandler(Exception)
def handle_error(error):
    logger.exception('Request failed', exc_info=error)  # Logs full trace
    return jsonify({'error': 'Internal server error'}), 500  # Generic to user
```

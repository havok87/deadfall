# Ordering Bugs: Validate-Then-Transform

Trace the exact consumer context. The examples show ordering risks; an escaping or filtering step only addresses the syntax for which it was designed.

## Sanitize-Then-Decode (Most Common)

```php
// VULNERABLE: sanitize runs on encoded input, decode undoes it
$input = strip_tags($user_input);      // strips <script>
$input = urldecode($input);            // %3Cscript%3E becomes <script>
echo $input;                           // XSS

// Addresses this ordering issue; still validate the final output context
$input = urldecode($user_input);
$input = strip_tags($input);
```

```python
# VULNERABLE: validate then normalize
if not re.search(r'[<>]', user_input):  # clean
    output = html.unescape(user_input)   # &lt;script&gt; → <script>

# Addresses this ordering issue: normalize then validate
normalized = html.unescape(user_input)
if not re.search(r'[<>]', normalized):
    output = normalized
```

## Sanitize-Then-Concatenate

```java
// VULNERABLE: sanitize individual parts, concatenate creates injection
String table = sanitize(request.getParameter("table"));  // "users"
String col = sanitize(request.getParameter("col"));      // "name"
String query = "SELECT " + col + " FROM " + table;
// Inspect what sanitize permits and whether each value remains one SQL identifier.

// Use allowlisted identifiers; bind data values with query parameters.
```

## Sanitize-Then-Template

```javascript
// Review candidate: trace escaping and any later reinterpretation
let safe = escapeHtml(userInput);       // escapes < > & " '
let html = template.render({data: safe}); // template uses {{{data}}} (raw)
// Triple-mustache omits template escaping; it does not undo escapeHtml by itself.

// Also watch for:
// - Jinja2 |safe filter after escaping
// - EJS <%- %> (unescaped) vs <%= %> (escaped)
// - Thymeleaf th:utext (unescaped) vs th:text (escaped)
```

Raw template output alone is not proof that already escaped text becomes executable. Identify a later decoding/reparse step or a mismatch between the escaping context and the final sink.

## Sanitize-Then-Normalize (Unicode)

```python
# VULNERABLE: filter then normalize
if '<' not in user_input and '>' not in user_input:
    normalized = unicodedata.normalize('NFKC', user_input)
    # U+FF1C (fullwidth <) normalizes to < after the check passed

# Addresses this ordering issue: normalize first
normalized = unicodedata.normalize('NFKC', user_input)
if '<' not in normalized and '>' not in normalized:
    output = normalized
```

## Second-Order Bypass

```python
# Review candidate: stored content is reused in a different context
def submit_comment(request):
    comment = sanitize_xss(request.POST['comment'])
    db.save(comment)  # stored clean

def admin_view(request):
    comments = db.get_all_comments()
    for c in comments:
        send_email(subject="New comment", body=c.text)  # HTML email, no escaping
```

Check whether the stored representation is safe for every actual consumer. Persistence alone does not undo sanitization; a later transformation, different context, or unsanitized alternate write path must explain the failure.

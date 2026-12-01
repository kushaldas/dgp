Domain branding and public access
=================================

Domain settings
---------------

An elevated domain administrator can adjust public branding::

    dgpctl system domain show
    dgpctl system domain set-displayname 'Example Identity'
    dgpctl system domain set-allow-easter-eggs false
    dgpctl system domain set-hmac-name-feature true
    dgpctl system domain set-image logo.svg
    dgpctl system domain remove-image

Structured setters preserve other settings and use the domain revision. The
underlying PUT replaces display name, seasonal preference and name-memorial flag
with the expected revision. Enabling keyed memorials reserves current account
names; disabling recording does not release existing reservations.

Images and CSS
--------------

Domain and OIDC application images accept PNG, JPEG, GIF, WebP or validated static
SVG, less than 256 KiB and at most 1024 by 1024 pixels. Active SVG content is
rejected. Public image responses use a fixed MIME type and inert content-security
policy. Application artwork uses ``system oauth2 set-image CLIENT FILE`` and
``remove-image CLIENT``.

Mount a local CSS file and set ``DGP_CSS_OVERRIDE`` to customize the portal. The
file is limited to 64 KiB and loaded at startup. The supplied portal keeps a simple
white background. Branding changes do not alter authentication or permissions.

Denied names
------------

Use::

    dgpctl system denied-names list
    dgpctl system denied-names set helpdesk support reserved_example

``set`` replaces the whole configurable list; it is not an append command.
Intrinsic reserved names remain protected. Adding an existing account's name to
the list does not prevent edits that retain its unchanged name. Renaming or new
creation still applies the current naming policy.

Anonymous directory projection
------------------------------

The credential-free anonymous identity has a validity window managed through
``GET/PUT /api/v1/system/anonymous``. Its public person/group views contain only a
fixed reduced projection; they omit mail, legal names, history and credentials.
The explicit anonymous CLI selection uses only these routes and never borrows a
cached credential.

Expire anonymous access to disable unauthenticated directory reads. Host clients
can instead use a service token with ``idm_unix_authentication_read``. This does
not disable public readiness or the login page. Public group detail bounds its
membership list and reports truncation; clients must not silently treat an
incomplete list as a complete authorization result.

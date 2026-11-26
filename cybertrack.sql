PRAGMA foreign_keys = ON;

BEGIN TRANSACTION;

CREATE TABLE users (
    user_id INTEGER PRIMARY KEY,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    role VARCHAR(30) NOT NULL
        CHECK (role IN ('Admin', 'Analyst', 'Manager'))
);

CREATE TABLE devices (
    device_id INTEGER PRIMARY KEY,
    hostname VARCHAR(100) UNIQUE NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    operating_system VARCHAR(100) NOT NULL,
    device_type VARCHAR(50) NOT NULL
);

CREATE TABLE vulnerabilities (
    vulnerability_id INTEGER PRIMARY KEY,
    vulnerability_name VARCHAR(150) NOT NULL,
    severity VARCHAR(20) NOT NULL
        CHECK (severity IN
        ('Low', 'Medium', 'High', 'Critical')),
    description TEXT NOT NULL
);

CREATE TABLE incident_categories (
    category_id INTEGER PRIMARY KEY,
    category_name VARCHAR(100) UNIQUE NOT NULL
);

CREATE TABLE device_vulnerabilities (
    device_id INTEGER NOT NULL,
    vulnerability_id INTEGER NOT NULL,
    discovered_date DATE NOT NULL,
    remediation_status VARCHAR(30) NOT NULL
        CHECK (remediation_status IN
        ('Open', 'In Progress', 'Patched')),

    PRIMARY KEY (device_id, vulnerability_id),

    FOREIGN KEY (device_id)
        REFERENCES devices(device_id),

    FOREIGN KEY (vulnerability_id)
        REFERENCES vulnerabilities(vulnerability_id)
);

CREATE TABLE incidents (
    incident_id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    category_id INTEGER NOT NULL,
    title VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,

    severity VARCHAR(20) NOT NULL
        CHECK (severity IN
        ('Low', 'Medium', 'High', 'Critical')),

    status VARCHAR(30) NOT NULL
        CHECK (status IN
        ('Open', 'Investigating', 'Resolved')),

    reported_date DATE NOT NULL,
    resolved_date DATE,

    CHECK (
        (status = 'Resolved'
         AND resolved_date IS NOT NULL)
        OR
        (status <> 'Resolved'
         AND resolved_date IS NULL)
    ),

    CHECK (
        resolved_date IS NULL
        OR resolved_date >= reported_date
    ),

    FOREIGN KEY (device_id)
        REFERENCES devices(device_id),

    FOREIGN KEY (category_id)
        REFERENCES incident_categories(category_id)
);

CREATE TABLE incident_assignments (
    incident_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    assigned_date DATE NOT NULL,

    PRIMARY KEY (incident_id, user_id),

    FOREIGN KEY (incident_id)
        REFERENCES incidents(incident_id),

    FOREIGN KEY (user_id)
        REFERENCES users(user_id)
);

CREATE INDEX idx_incidents_status
ON incidents(status);

CREATE INDEX idx_incidents_device
ON incidents(device_id);

CREATE INDEX idx_assignments_user
ON incident_assignments(user_id);

CREATE INDEX idx_device_vulnerability
ON device_vulnerabilities(vulnerability_id);
INSERT INTO users VALUES
(1, 'Alex Morgan', 'alex@example.com', 'Admin'),
(2, 'Sarah Lee', 'sarah@example.com', 'Analyst'),
(3, 'David Chen', 'david@example.com', 'Analyst'),
(4, 'Maria Lopez', 'maria@example.com', 'Analyst'),
(5, 'James Wilson', 'james@example.com', 'Manager');

INSERT INTO devices VALUES
(1, 'WEB-SERVER-01', '192.168.10.10',
 'Ubuntu 24.04', 'Web Server'),
(2, 'DB-SERVER-01', '192.168.10.20',
 'Ubuntu 24.04', 'Database Server'),
(3, 'WORKSTATION-01', '192.168.10.30',
 'Windows 11', 'Workstation'),
(4, 'MAIL-SERVER-01', '192.168.10.40',
 'Debian Linux', 'Mail Server'),
(5, 'NETWORK-FW-01', '192.168.10.50',
 'Linux', 'Firewall');

INSERT INTO vulnerabilities VALUES
(1, 'SQL Injection', 'Critical',
 'Unsafe database query construction'),
(2, 'Cross-Site Scripting', 'High',
 'Improper output encoding'),
(3, 'Outdated Software', 'High',
 'Missing security updates'),
(4, 'Weak Authentication', 'Critical',
 'Insufficient authentication controls'),
(5, 'Missing Security Headers', 'Medium',
 'Incomplete HTTP security headers');

INSERT INTO incident_categories VALUES
(1, 'Malware'),
(2, 'Phishing'),
(3, 'Web Application Attack'),
(4, 'Unauthorized Access'),
(5, 'Denial of Service');

INSERT INTO device_vulnerabilities VALUES
(1, 1, '2026-11-20', 'Open'),
(1, 2, '2026-11-20', 'In Progress'),
(1, 5, '2026-11-20', 'Patched'),
(2, 1, '2026-11-21', 'Open'),
(2, 3, '2026-11-21', 'Open'),
(3, 3, '2026-11-22', 'Patched'),
(3, 4, '2026-11-22', 'Open'),
(4, 4, '2026-11-23', 'In Progress'),
(5, 3, '2026-11-24', 'Patched'),
(5, 4, '2026-11-24', 'Open');

INSERT INTO incidents VALUES
(1, 1, 3, 'Suspicious database input',
 'Potential SQL injection detected',
 'Critical', 'Investigating',
 '2026-11-20', NULL),

(2, 3, 1, 'Malware alert',
 'Suspicious file quarantined',
 'High', 'Resolved',
 '2026-11-21', '2026-11-22'),

(3, 4, 2, 'Phishing email',
 'Suspicious email reported',
 'Medium', 'Resolved',
 '2026-11-22', '2026-11-23'),

(4, 2, 4, 'Unauthorized login',
 'Unexpected authentication activity',
 'Critical', 'Open',
 '2026-11-23', NULL),

(5, 5, 5, 'Traffic anomaly',
 'Unusual network request volume',
 'High', 'Investigating',
 '2026-11-24', NULL),

(6, 1, 3, 'Suspicious script input',
 'Potential XSS activity detected',
 'High', 'Open',
 '2026-11-25', NULL);

INSERT INTO incident_assignments VALUES
(1, 2, '2026-11-20'),
(1, 3, '2026-11-20'),
(2, 4, '2026-11-21'),
(3, 2, '2026-11-22'),
(4, 3, '2026-11-23'),
(4, 1, '2026-11-23'),
(5, 4, '2026-11-24'),
(6, 2, '2026-11-25');

COMMIT;
SELECT
    d.hostname,
    d.ip_address,
    v.vulnerability_name,
    v.severity,
    dv.remediation_status,
    dv.discovered_date
FROM devices AS d
JOIN device_vulnerabilities AS dv
    ON d.device_id = dv.device_id
JOIN vulnerabilities AS v
    ON dv.vulnerability_id = v.vulnerability_id
WHERE v.severity = 'Critical'
    AND dv.remediation_status <> 'Patched'
ORDER BY dv.discovered_date;
SELECT
    u.full_name,
    u.role,
    COUNT(i.incident_id) AS total_assignments,
    SUM(
        CASE
            WHEN i.status IN ('Open', 'Investigating')
            THEN 1
            ELSE 0
        END
    ) AS active_incidents
FROM users AS u
LEFT JOIN incident_assignments AS ia
    ON u.user_id = ia.user_id
LEFT JOIN incidents AS i
    ON ia.incident_id = i.incident_id
WHERE u.role = 'Analyst'
GROUP BY u.user_id, u.full_name, u.role
ORDER BY active_incidents DESC, u.full_name;
SELECT
    c.category_name,
    COUNT(i.incident_id) AS total_incidents,

    SUM(
        CASE WHEN i.status = 'Resolved'
        THEN 1 ELSE 0 END
    ) AS resolved_incidents,

    SUM(
        CASE
            WHEN i.status IN ('Open', 'Investigating')
            THEN 1 ELSE 0
        END
    ) AS active_incidents,

    ROUND(
        100.0 * SUM(
            CASE WHEN i.status = 'Resolved'
            THEN 1 ELSE 0 END
        ) / NULLIF(COUNT(i.incident_id), 0),
        2
    ) AS resolution_rate_percent,

    ROUND(
        AVG(
            CASE WHEN i.status = 'Resolved'
            THEN JULIANDAY(i.resolved_date)
                 - JULIANDAY(i.reported_date)
            END
        ), 2
    ) AS avg_resolution_days

FROM incident_categories AS c
LEFT JOIN incidents AS i
    ON c.category_id = i.category_id
GROUP BY c.category_id, c.category_name
ORDER BY resolution_rate_percent ASC;

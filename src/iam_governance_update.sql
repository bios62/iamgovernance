-- =============================================================================
-- IAM GOVERNANCE SYSTEM - MySQL Database Script
-- Generert: 2026-04-14
-- Beskrivelse: Laster IAM-data fra JSON-struktur inn i 3 normaliserte tabeller
-- =============================================================================

CREATE DATABASE IF NOT EXISTS iam_governance
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE iam_governance;

-- =============================================================================
-- TABELL 1: iam_dictionary
-- Live IAM-katalog over aktive brukere
-- =============================================================================

CREATE TABLE IF NOT EXISTS iam_dictionary (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id         VARCHAR(20)  NOT NULL UNIQUE COMMENT 'Ekstern bruker-ID fra kildesystem',
    username        VARCHAR(100) NOT NULL UNIQUE,
    email           VARCHAR(255) NOT NULL UNIQUE,
    full_name       VARCHAR(255) NOT NULL,
    department      VARCHAR(100),
    status          ENUM('active', 'inactive', 'terminated') NOT NULL DEFAULT 'active',
    last_logon      DATETIME     COMMENT 'Siste vellykkede innlogging',
    last_failed_logon DATETIME   COMMENT 'Siste mislykkede innloggingsforsøk',
    failed_logons_14d SMALLINT UNSIGNED NOT NULL DEFAULT 0
                     COMMENT 'Antall mislykkede innlogginger siste 14 dager',
    created_date    DATE,
    -- Gruppemedlemskap lagres som boolean-kolonner for enkel spørring
    grp_admin       TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = medlem av Admin-gruppen',
    grp_user        TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = medlem av User-gruppen',
    grp_test_user   TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = medlem av Test User-gruppen',
    grp_developer   TINYINT(1) NOT NULL DEFAULT 0 COMMENT '1 = medlem av Developer-gruppen',
    -- Metadata
    record_created  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    record_updated  DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    INDEX idx_status             (status),
    INDEX idx_department         (department),
    INDEX idx_last_logon         (last_logon),
    INDEX idx_last_failed_logon  (last_failed_logon),
    INDEX idx_failed_logons_14d  (failed_logons_14d),
    INDEX idx_grp_admin          (grp_admin),
    INDEX idx_grp_developer      (grp_developer)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Live IAM-katalog - kilde til sannhet for aktive brukerkontoer';


-- =============================================================================
-- TABELL 2: iam_audit_trail
-- Revisjonslogg for alle brukeroperasjoner
-- =============================================================================

CREATE TABLE IF NOT EXISTS iam_audit_trail (
    id                  INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    event_id            VARCHAR(20)  NOT NULL UNIQUE,
    event_timestamp     DATETIME     NOT NULL,
    event_type          ENUM(
                            'USER_CREATED',
                            'USER_DEACTIVATED',
                            'USER_TERMINATED',
                            'GROUP_MODIFIED'
                        ) NOT NULL,
    target_user_id      VARCHAR(20)  NOT NULL COMMENT 'user_id til brukeren hendelsen gjelder',
    target_username     VARCHAR(100) NOT NULL,
    performed_by        VARCHAR(100) NOT NULL COMMENT 'username til den som utførte handlingen',
    performed_by_id     VARCHAR(20)  NOT NULL COMMENT 'user_id til den som utførte handlingen',
    ip_address          VARCHAR(45)  COMMENT 'Supports IPv4 and IPv6',
    details             TEXT,
    record_created      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_event_type        (event_type),
    INDEX idx_event_timestamp   (event_timestamp),
    INDEX idx_target_user       (target_user_id),
    INDEX idx_performed_by      (performed_by_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Uforanderlig revisjonslogg for alle IAM-operasjoner';


-- =============================================================================
-- TABELL 3: governance_snapshot
-- Tidsstemplede kopier av IAM-katalogen for governance-gjennomganger.
-- Hver rad representerer én bruker i én gitt snapshot.
-- Nye snapshots tas ved å kalle stored procedure: sp_take_governance_snapshot()
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance_snapshot (
    id                  INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    -- Snapshot-kontroll: identifiserer hvilken "runde" denne raden tilhører
    snapshot_id         INT UNSIGNED NOT NULL COMMENT 'Alle rader fra samme snapshot deler denne ID-en',
    snapshot_taken_at   DATETIME     NOT NULL COMMENT 'Tidspunkt da snapshoten ble tatt',
    snapshot_label      VARCHAR(255)          COMMENT 'Valgfritt navn, f.eks. "Kvartalskontroll Q2-2026"',
    snapshot_taken_by   VARCHAR(100)          COMMENT 'Bruker eller system som initierte snapshot',
    -- OCI-kontekst: domene og tenancy brukeren tilhørte på snapshot-tidspunktet
    domain_name         VARCHAR(255)          COMMENT 'OCI Identity Domain display name',
    tenancy_name        VARCHAR(255)          COMMENT 'OCI Tenancy display name',
    -- Brukerdata (kopi fra IAM på snapshot-tidspunktet)
    user_id             VARCHAR(255) NOT NULL COMMENT 'OCI OCID eller lokal bruker-ID',
    username            VARCHAR(100) NOT NULL,
    email               VARCHAR(255) NOT NULL,
    full_name           VARCHAR(255) NOT NULL,
    department          VARCHAR(100),
    status              ENUM('active', 'inactive', 'terminated') NOT NULL,
    last_logon          DATETIME     COMMENT 'Siste vellykkede innlogging ved snapshot-tidspunkt',
    last_failed_logon   DATETIME     COMMENT 'Siste mislykkede innloggingsforsøk',
    failed_logons_14d   SMALLINT UNSIGNED NOT NULL DEFAULT 0
                        COMMENT 'Antall mislykkede innlogginger siste 14 dager',
    created_date        DATE,
    grp_admin           TINYINT(1)   NOT NULL DEFAULT 0,
    grp_user            TINYINT(1)   NOT NULL DEFAULT 0,
    grp_test_user       TINYINT(1)   NOT NULL DEFAULT 0,
    grp_developer       TINYINT(1)   NOT NULL DEFAULT 0,
    -- Avviksstatus: settes av governance-prosessen ved sammenligning med live-data
    deviation_flag      TINYINT(1)   NOT NULL DEFAULT 0 COMMENT '1 = avvik funnet vs. live IAM',
    deviation_note      TEXT                  COMMENT 'Beskrivelse av avvik',
    record_created      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,

    INDEX idx_snapshot_id       (snapshot_id),
    INDEX idx_snapshot_taken_at (snapshot_taken_at),
    INDEX idx_user_id           (user_id(64)),
    INDEX idx_deviation_flag    (deviation_flag),
    INDEX idx_domain_name       (domain_name),
    INDEX idx_tenancy_name      (tenancy_name),
    -- Unik constraint: én bruker per snapshot per domene
    UNIQUE KEY uq_snapshot_user_domain (snapshot_id, user_id(64), domain_name(64))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Tidsstemplede IAM-snapshots for governance og samsvarskontroll';


-- =============================================================================
-- HJELPTABELL: governance_snapshot_registry
-- Holder oversikt over alle snapshots som er tatt
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance_snapshot_registry (
    snapshot_id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    snapshot_taken_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    snapshot_label      VARCHAR(255),
    snapshot_taken_by   VARCHAR(100),
    -- OCI-kontekst: hvilke domener og tenancy ble inkludert i snapshoten
    domain_names        TEXT                  COMMENT 'Komma-separert liste over domener inkludert i snapshot',
    tenancy_name        VARCHAR(255)          COMMENT 'OCI Tenancy display name',
    user_count          INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'Antall brukere i snapshoten',
    deviation_count     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT 'Antall avvik funnet',
    notes               TEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='Register over alle governance-snapshots';


-- =============================================================================
-- STORED PROCEDURE: sp_take_governance_snapshot
-- Tar en ny snapshot av live IAM-data og lagrer den i governance_snapshot.
-- Bruk: CALL sp_take_governance_snapshot('Kvartalskontroll Q2-2026', 'magnus.aas');
-- =============================================================================

DELIMITER $$

CREATE PROCEDURE sp_take_governance_snapshot(
    IN  p_label       VARCHAR(255),
    IN  p_taken_by    VARCHAR(100),
    IN  p_domain_names TEXT,
    IN  p_tenancy_name VARCHAR(255),
    OUT p_snapshot_id INT UNSIGNED
)
BEGIN
    DECLARE v_snapshot_id INT UNSIGNED;
    DECLARE v_user_count  INT UNSIGNED DEFAULT 0;

    -- 1. Registrer ny snapshot i registry (inkludert domene/tenancy-kontekst)
    INSERT INTO governance_snapshot_registry
        (snapshot_taken_at, snapshot_label, snapshot_taken_by, domain_names, tenancy_name)
    VALUES (NOW(), p_label, p_taken_by, p_domain_names, p_tenancy_name);

    SET v_snapshot_id = LAST_INSERT_ID();
    SET p_snapshot_id = v_snapshot_id;

    -- 2. Kopier alle aktive brukere fra live IAM inn i snapshot
    INSERT INTO governance_snapshot (
        snapshot_id, snapshot_taken_at, snapshot_label, snapshot_taken_by,
        domain_name, tenancy_name,
        user_id, username, email, full_name, department, status,
        last_logon, last_failed_logon, failed_logons_14d, created_date,
        grp_admin, grp_user, grp_test_user, grp_developer
    )
    SELECT
        v_snapshot_id,
        NOW(),
        p_label,
        p_taken_by,
        IFNULL(p_domain_names, 'demo'),
        IFNULL(p_tenancy_name, 'demo'),
        user_id, username, email, full_name, department, status,
        last_logon, last_failed_logon, failed_logons_14d, created_date,
        grp_admin, grp_user, grp_test_user, grp_developer
    FROM iam_dictionary
    WHERE status = 'active';

    -- 3. Oppdater user_count i registry
    SET v_user_count = ROW_COUNT();
    UPDATE governance_snapshot_registry
    SET user_count = v_user_count
    WHERE snapshot_id = v_snapshot_id;

    SELECT CONCAT('Snapshot #', v_snapshot_id, ' opprettet med ', v_user_count, ' brukere.') AS melding;
END$$

DELIMITER ;


-- =============================================================================
-- STORED PROCEDURE: sp_compare_snapshot_to_live
-- Sammenligner en gitt snapshot med live IAM og merker avvik.
-- Bruk: CALL sp_compare_snapshot_to_live(1);
-- =============================================================================

DELIMITER $$

CREATE PROCEDURE sp_compare_snapshot_to_live(
    IN p_snapshot_id INT UNSIGNED
)
BEGIN
    DECLARE v_deviation_count INT UNSIGNED DEFAULT 0;

    -- Nullstill tidligere avviksflagg for denne snapshoten
    UPDATE governance_snapshot
    SET deviation_flag = 0, deviation_note = NULL
    WHERE snapshot_id = p_snapshot_id;

    -- A) Brukere i snapshot som ikke lenger finnes aktivt i live IAM
    --    (sammenlignes på tvers av domener — bruker user_id som nøkkel)
    UPDATE governance_snapshot gs
    LEFT JOIN iam_dictionary live ON gs.user_id = live.user_id AND live.status = 'active'
    SET gs.deviation_flag = 1,
        gs.deviation_note = CONCAT(
            'AVVIK: Bruker fantes i snapshot men er ikke lenger aktiv i live IAM. ',
            'Domene: ', IFNULL(gs.domain_name, 'ukjent'), '. ',
            'Live-status: ', IFNULL(live.status, 'IKKE FUNNET')
        )
    WHERE gs.snapshot_id = p_snapshot_id
      AND live.user_id IS NULL;

    -- B) Gruppemedlemskap endret siden snapshot
    UPDATE governance_snapshot gs
    INNER JOIN iam_dictionary live ON gs.user_id = live.user_id
    SET gs.deviation_flag = 1,
        gs.deviation_note = CONCAT(
            IFNULL(gs.deviation_note, ''),
            ' AVVIK: Gruppemedlemskap endret siden snapshot. ',
            'Domene: ', IFNULL(gs.domain_name, 'ukjent'), '. ',
            'Snapshot: [Admin=', gs.grp_admin, ',User=', gs.grp_user,
            ',TestUser=', gs.grp_test_user, ',Dev=', gs.grp_developer, '] ',
            'Live: [Admin=', live.grp_admin, ',User=', live.grp_user,
            ',TestUser=', live.grp_test_user, ',Dev=', live.grp_developer, ']'
        )
    WHERE gs.snapshot_id = p_snapshot_id
      AND (
          gs.grp_admin     != live.grp_admin     OR
          gs.grp_user      != live.grp_user      OR
          gs.grp_test_user != live.grp_test_user OR
          gs.grp_developer != live.grp_developer
      );

    -- C) Tell totale avvik og oppdater registry
    SELECT COUNT(*) INTO v_deviation_count
    FROM governance_snapshot
    WHERE snapshot_id = p_snapshot_id AND deviation_flag = 1;

    UPDATE governance_snapshot_registry
    SET deviation_count = v_deviation_count
    WHERE snapshot_id = p_snapshot_id;

    -- D) Rapport: brukere i live IAM som MANGLER i snapshot (nye brukere)
    SELECT
        live.user_id,
        live.username,
        live.full_name,
        live.department,
        live.created_date,
        'IKKE I SNAPSHOT - Ny bruker opprettet etter snapshot' AS avvik
    FROM iam_dictionary live
    LEFT JOIN governance_snapshot gs
        ON live.user_id = gs.user_id AND gs.snapshot_id = p_snapshot_id
    WHERE live.status = 'active'
      AND gs.user_id IS NULL;

    SELECT CONCAT('Sammenligning fullført. Avvik funnet: ', v_deviation_count) AS resultat;
END$$

DELIMITER ;


-- =============================================================================
-- DATA LOAD: TABELL 1 - iam_dictionary (60 live brukere)
-- =============================================================================

INSERT INTO iam_dictionary (user_id, username, email, full_name, department, status, last_logon, created_date, grp_admin, grp_user, grp_test_user, grp_developer) VALUES
('USR-001', 'anders.bakke',       'anders.bakke@firma.no',       'Anders Bakke',          'IT',        'active', '2026-04-14 07:22:10', '2023-02-15', 1, 0, 0, 1),
('USR-002', 'bente.haugen',       'bente.haugen@firma.no',       'Bente Haugen',           'HR',        'active', '2026-04-13 15:44:33', '2022-08-01', 0, 1, 0, 0),
('USR-003', 'christian.vik',      'christian.vik@firma.no',      'Christian Vik',          'Utvikling', 'active', '2026-04-14 06:55:02', '2021-11-20', 0, 0, 0, 1),
('USR-004', 'dagny.solberg',      'dagny.solberg@firma.no',      'Dagny Solberg',          'QA',        'active', '2026-04-11 09:10:55', '2024-01-08', 0, 1, 1, 0),
('USR-005', 'erik.moen',          'erik.moen@firma.no',          'Erik Moen',              'IT',        'active', '2026-04-14 08:01:44', '2020-06-10', 1, 0, 0, 0),
('USR-006', 'frida.lund',         'frida.lund@firma.no',         'Frida Lund',             'Økonomi',   'active', '2026-04-12 14:23:11', '2023-09-19', 0, 1, 0, 0),
('USR-007', 'gunnar.dahl',        'gunnar.dahl@firma.no',        'Gunnar Dahl',            'Utvikling', 'active', '2026-04-13 11:05:29', '2022-03-14', 0, 0, 1, 1),
('USR-008', 'hanne.nygaard',      'hanne.nygaard@firma.no',      'Hanne Nygaard',          'Salg',      'active', '2026-04-10 16:38:00', '2023-05-22', 0, 1, 0, 0),
('USR-009', 'ivar.strand',        'ivar.strand@firma.no',        'Ivar Strand',            'IT',        'active', '2026-04-14 07:50:17', '2019-12-01', 1, 0, 0, 1),
('USR-010', 'jorun.bjork',        'jorun.bjork@firma.no',        'Jorun Bjørk',            'Marked',    'active', '2026-04-09 10:11:45', '2024-03-05', 0, 1, 0, 0),
('USR-011', 'knut.elstad',        'knut.elstad@firma.no',        'Knut Elstad',            'Utvikling', 'active', '2026-04-13 17:22:08', '2021-07-15', 0, 0, 0, 1),
('USR-012', 'lena.thorsen',       'lena.thorsen@firma.no',       'Lena Thorsen',           'QA',        'active', '2026-04-14 06:30:52', '2022-11-30', 0, 1, 1, 0),
('USR-013', 'magnus.aas',         'magnus.aas@firma.no',         'Magnus Aas',             'Ledelse',   'active', '2026-04-14 07:15:03', '2018-04-20', 1, 0, 0, 0),
('USR-014', 'nina.hagen',         'nina.hagen@firma.no',         'Nina Hagen',             'HR',        'active', '2026-04-08 13:45:30', '2023-01-17', 0, 1, 0, 0),
('USR-015', 'ole.kristiansen',    'ole.kristiansen@firma.no',    'Ole Kristiansen',        'Utvikling', 'active', '2026-04-13 09:02:55', '2020-09-08', 0, 0, 0, 1),
('USR-016', 'petra.johnsen',      'petra.johnsen@firma.no',      'Petra Johnsen',          'Økonomi',   'active', '2026-04-14 08:00:01', '2024-02-14', 0, 1, 0, 0),
('USR-017', 'rune.svendsen',      'rune.svendsen@firma.no',      'Rune Svendsen',          'QA',        'active', '2026-04-07 11:59:44', '2025-01-10', 0, 0, 1, 0),
('USR-018', 'sigrid.olsen',       'sigrid.olsen@firma.no',       'Sigrid Olsen',           'Salg',      'active', '2026-04-13 14:10:22', '2022-06-28', 0, 1, 0, 0),
('USR-019', 'tor.lindqvist',      'tor.lindqvist@firma.no',      'Tor Lindqvist',          'IT',        'active', '2026-04-14 07:05:38', '2021-03-01', 1, 0, 0, 1),
('USR-020', 'una.berge',          'una.berge@firma.no',          'Una Berge',              'Marked',    'active', '2026-04-11 12:48:19', '2023-07-04', 0, 1, 0, 0),
('USR-021', 'vegard.lie',         'vegard.lie@firma.no',         'Vegard Lie',             'Utvikling', 'active', '2026-04-13 16:35:50', '2020-12-11', 0, 0, 0, 1),
('USR-022', 'wenche.halvorsen',   'wenche.halvorsen@firma.no',   'Wenche Halvorsen',       'QA',        'active', '2026-04-10 08:22:07', '2024-04-01', 0, 1, 1, 0),
('USR-023', 'yngvar.roed',        'yngvar.roed@firma.no',        'Yngvar Røed',            'Salg',      'active', '2026-04-12 15:55:40', '2022-10-03', 0, 1, 0, 0),
('USR-024', 'astrid.holt',        'astrid.holt@firma.no',        'Astrid Holt',            'IT',        'active', '2026-04-14 07:40:14', '2019-05-27', 1, 0, 0, 0),
('USR-025', 'bjorn.naess',        'bjorn.naess@firma.no',        'Bjørn Næss',             'Økonomi',   'active', '2026-04-13 10:18:33', '2023-08-16', 0, 1, 0, 0),
('USR-026', 'cecilie.evensen',    'cecilie.evensen@firma.no',    'Cecilie Evensen',        'Utvikling', 'active', '2026-04-14 06:48:59', '2021-09-22', 0, 0, 0, 1),
('USR-027', 'dag.ottesen',        'dag.ottesen@firma.no',        'Dag Ottesen',            'HR',        'active', '2026-04-09 14:02:27', '2024-06-09', 0, 1, 0, 0),
('USR-028', 'else.vangen',        'else.vangen@firma.no',        'Else Vangen',            'QA',        'active', '2026-04-08 09:30:05', '2025-02-03', 0, 0, 1, 0),
('USR-029', 'finn.aune',          'finn.aune@firma.no',          'Finn Aune',              'Utvikling', 'active', '2026-04-13 13:42:16', '2022-05-18', 0, 0, 0, 1),
('USR-030', 'gro.sundal',         'gro.sundal@firma.no',         'Gro Sundal',             'Marked',    'active', '2026-04-11 11:20:48', '2023-11-14', 0, 1, 0, 0),
('USR-031', 'halvard.pettersen',  'halvard.pettersen@firma.no',  'Halvard Pettersen',      'Salg',      'active', '2026-04-12 16:05:31', '2022-04-07', 0, 1, 0, 0),
('USR-032', 'ingrid.strom',       'ingrid.strom@firma.no',       'Ingrid Strøm',           'IT',        'active', '2026-04-14 07:58:20', '2020-01-13', 1, 1, 0, 0),
('USR-033', 'jakob.wold',         'jakob.wold@firma.no',         'Jakob Wold',             'Utvikling', 'active', '2026-04-13 12:33:07', '2021-06-02', 0, 0, 0, 1),
('USR-034', 'katrine.sandvik',    'katrine.sandvik@firma.no',    'Katrine Sandvik',        'Økonomi',   'active', '2026-04-10 15:17:54', '2023-12-01', 0, 1, 0, 0),
('USR-035', 'lars.hegge',         'lars.hegge@firma.no',         'Lars Hegge',             'QA',        'active', '2026-04-13 08:50:41', '2024-08-20', 0, 0, 1, 1),
('USR-036', 'marte.fossheim',     'marte.fossheim@firma.no',     'Marte Fossheim',         'HR',        'active', '2026-04-14 07:10:28', '2022-02-25', 0, 1, 0, 0),
('USR-037', 'nils.granberg',      'nils.granberg@firma.no',      'Nils Granberg',          'Utvikling', 'active', '2026-04-13 15:02:13', '2020-10-30', 0, 0, 0, 1),
('USR-038', 'olaug.fredriksen',   'olaug.fredriksen@firma.no',   'Olaug Fredriksen',       'Marked',    'active', '2026-04-11 13:45:02', '2023-04-11', 0, 1, 0, 0),
('USR-039', 'per.magnusson',      'per.magnusson@firma.no',      'Per Magnusson',          'Ledelse',   'active', '2026-04-14 07:30:09', '2018-09-03', 1, 0, 0, 0),
('USR-040', 'ragnhild.tvedt',     'ragnhild.tvedt@firma.no',     'Ragnhild Tvedt',         'Salg',      'active', '2026-04-10 10:28:47', '2023-06-17', 0, 1, 0, 0),
('USR-041', 'sverre.holand',      'sverre.holand@firma.no',      'Sverre Høland',          'Utvikling', 'active', '2026-04-13 09:58:36', '2022-01-19', 0, 0, 1, 1),
('USR-042', 'torunn.mikalsen',    'torunn.mikalsen@firma.no',    'Torunn Mikalsen',        'Økonomi',   'active', '2026-04-12 11:15:23', '2023-10-08', 0, 1, 0, 0),
('USR-043', 'ulrik.blix',         'ulrik.blix@firma.no',         'Ulrik Blix',             'Utvikling', 'active', '2026-04-14 06:40:11', '2021-04-14', 0, 0, 0, 1),
('USR-044', 'vilde.eide',         'vilde.eide@firma.no',         'Vilde Eide',             'HR',        'active', '2026-04-09 16:52:00', '2024-05-06', 0, 1, 0, 0),
('USR-045', 'william.garvik',     'william.garvik@firma.no',     'William Garvik',         'QA',        'active', '2026-04-07 14:33:48', '2025-03-01', 0, 0, 1, 0),
('USR-046', 'xenia.haugen',       'xenia.haugen@firma.no',       'Xenia Haugen',           'Marked',    'active', '2026-04-13 10:48:55', '2022-07-22', 0, 1, 0, 0),
('USR-047', 'yngvild.paulsen',    'yngvild.paulsen@firma.no',    'Yngvild Paulsen',        'Utvikling', 'active', '2026-04-14 07:02:42', '2020-05-04', 0, 0, 0, 1),
('USR-048', 'zara.lindberg',      'zara.lindberg@firma.no',      'Zara Lindberg',          'QA',        'active', '2026-04-11 08:19:30', '2023-03-28', 0, 1, 1, 0),
('USR-049', 'arne.skistad',       'arne.skistad@firma.no',       'Arne Skistad',           'IT',        'active', '2026-04-14 07:48:19', '2019-08-12', 1, 0, 0, 1),
('USR-050', 'berit.norseth',      'berit.norseth@firma.no',      'Berit Norseth',          'Økonomi',   'active', '2026-04-12 09:44:07', '2022-12-09', 0, 1, 0, 0),
('USR-051', 'cato.opsahl',        'cato.opsahl@firma.no',        'Cato Opsahl',            'Utvikling', 'active', '2026-04-13 14:55:42', '2021-08-17', 0, 0, 0, 1),
('USR-052', 'dina.fjelstad',      'dina.fjelstad@firma.no',      'Dina Fjelstad',          'Salg',      'active', '2026-04-10 11:37:15', '2023-02-01', 0, 1, 0, 0),
('USR-053', 'eivind.torbjornsen', 'eivind.torbjornsen@firma.no', 'Eivind Torbjørnsen',     'IT',        'active', '2026-04-14 07:25:04', '2020-03-23', 1, 0, 0, 0),
('USR-054', 'fanny.rekdal',       'fanny.rekdal@firma.no',       'Fanny Rekdal',           'HR',        'active', '2026-04-11 14:08:51', '2023-09-05', 0, 1, 0, 0),
('USR-055', 'geir.kolstad',       'geir.kolstad@firma.no',       'Geir Kolstad',           'Utvikling', 'active', '2026-04-13 11:55:28', '2021-12-14', 0, 1, 0, 1),
('USR-056', 'hilde.ormestad',     'hilde.ormestad@firma.no',     'Hilde Ørmestad',         'Marked',    'active', '2026-04-12 10:22:37', '2022-09-01', 0, 1, 0, 0),
('USR-057', 'isak.brunstad',      'isak.brunstad@firma.no',      'Isak Brunstad',          'QA',        'active', '2026-04-08 15:40:13', '2025-01-28', 0, 0, 1, 0),
('USR-058', 'judith.skaret',      'judith.skaret@firma.no',      'Judith Skaret',          'Økonomi',   'active', '2026-04-13 08:15:02', '2022-11-07', 0, 1, 0, 0),
('USR-059', 'kristoffer.haug',    'kristoffer.haug@firma.no',    'Kristoffer Haug',        'Utvikling', 'active', '2026-04-14 06:58:47', '2021-02-10', 0, 0, 0, 1),
('USR-060', 'laila.rustad',       'laila.rustad@firma.no',       'Laila Rustad',           'Salg',      'active', '2026-04-11 16:30:59', '2023-07-21', 0, 1, 0, 0);


-- =============================================================================
-- DATA LOAD: TABELL 2 - iam_audit_trail (25 hendelser)
-- =============================================================================

INSERT INTO iam_audit_trail (event_id, event_timestamp, event_type, target_user_id, target_username, performed_by, performed_by_id, ip_address, details) VALUES
('EVT-001', '2026-04-14 07:00:11', 'USER_CREATED',     'USR-060',    'laila.rustad',       'erik.moen',      'USR-005', '10.0.1.15', 'Ny bruker opprettet i Salg-avdelingen'),
('EVT-002', '2026-04-13 16:30:00', 'USER_DEACTIVATED', 'USR-EX-001', 'torbjorn.hegdal',    'magnus.aas',     'USR-013', '10.0.1.22', 'Bruker deaktivert - permisjon'),
('EVT-003', '2026-04-13 14:00:05', 'USER_CREATED',     'USR-059',    'kristoffer.haug',    'ivar.strand',    'USR-009', '10.0.1.15', 'Ny utvikler ansatt'),
('EVT-004', '2026-04-12 11:15:30', 'GROUP_MODIFIED',   'USR-032',    'ingrid.strom',       'anders.bakke',   'USR-001', '10.0.1.11', 'Lagt til i Admin-gruppe etter rolleendring'),
('EVT-005', '2026-04-11 09:45:22', 'USER_TERMINATED',  'USR-EX-002', 'per.askildsrud',     'astrid.holt',    'USR-024', '10.0.1.18', 'Brukerkonto terminert - sluttet i bedriften'),
('EVT-006', '2026-04-10 13:20:00', 'USER_CREATED',     'USR-057',    'isak.brunstad',      'erik.moen',      'USR-005', '10.0.1.15', 'Testbruker opprettet for QA-prosjekt'),
('EVT-007', '2026-04-09 10:05:11', 'USER_CREATED',     'USR-058',    'judith.skaret',      'ivar.strand',    'USR-009', '10.0.1.15', 'Ny bruker i Økonomi'),
('EVT-008', '2026-04-08 15:30:44', 'USER_DEACTIVATED', 'USR-EX-003', 'sissel.kvernmo',     'per.magnusson',  'USR-039', '10.0.1.22', 'Midlertidig deaktivering - sikkerhetsrevisjon'),
('EVT-009', '2026-04-07 12:00:00', 'USER_CREATED',     'USR-055',    'geir.kolstad',       'anders.bakke',   'USR-001', '10.0.1.11', 'Ny senior utvikler ansatt'),
('EVT-010', '2026-04-06 09:15:33', 'USER_TERMINATED',  'USR-EX-004', 'kristin.vesterheim', 'astrid.holt',    'USR-024', '10.0.1.18', 'Ansettelsesforhold avsluttet'),
('EVT-011', '2026-04-05 14:45:55', 'GROUP_MODIFIED',   'USR-019',    'tor.lindqvist',      'magnus.aas',     'USR-013', '10.0.1.22', 'Lagt til Admin-tilgang etter forfremmelse'),
('EVT-012', '2026-04-04 11:00:22', 'USER_CREATED',     'USR-056',    'hilde.ormestad',     'erik.moen',      'USR-005', '10.0.1.15', 'Ny markeds-koordinator'),
('EVT-013', '2026-04-03 16:10:07', 'USER_DEACTIVATED', 'USR-EX-005', 'rolf.bergstrom',     'ivar.strand',    'USR-009', '10.0.1.15', 'Bruker deaktivert - langvarig fravær'),
('EVT-014', '2026-04-02 10:30:48', 'USER_CREATED',     'USR-054',    'fanny.rekdal',       'anders.bakke',   'USR-001', '10.0.1.11', 'Ny HR-koordinator ansatt'),
('EVT-015', '2026-04-01 08:55:15', 'USER_TERMINATED',  'USR-EX-006', 'anne.grete.boe',     'per.magnusson',  'USR-039', '10.0.1.22', 'Pensjonering - konto terminert'),
('EVT-016', '2026-03-31 13:22:34', 'USER_CREATED',     'USR-053',    'eivind.torbjornsen', 'erik.moen',      'USR-005', '10.0.1.15', 'IT-admin-stilling besatt'),
('EVT-017', '2026-03-30 09:40:01', 'GROUP_MODIFIED',   'USR-007',    'gunnar.dahl',        'ivar.strand',    'USR-009', '10.0.1.15', 'Test User-tilgang lagt til for sprintperiode'),
('EVT-018', '2026-03-29 15:05:27', 'USER_CREATED',     'USR-052',    'dina.fjelstad',      'anders.bakke',   'USR-001', '10.0.1.11', 'Ny salgskonsulent ansatt'),
('EVT-019', '2026-03-28 11:50:19', 'USER_DEACTIVATED', 'USR-EX-007', 'guttorm.selnes',     'astrid.holt',    'USR-024', '10.0.1.18', 'Konto deaktivert - kompromittert passord'),
('EVT-020', '2026-03-27 14:20:53', 'USER_CREATED',     'USR-051',    'cato.opsahl',        'erik.moen',      'USR-005', '10.0.1.15', 'Backend-utvikler ansatt'),
('EVT-021', '2026-03-26 10:00:00', 'USER_TERMINATED',  'USR-EX-008', 'marit.huseby',       'magnus.aas',     'USR-013', '10.0.1.22', 'Avskjed - kontrakt ikke fornyet'),
('EVT-022', '2026-03-25 08:30:42', 'USER_CREATED',     'USR-050',    'berit.norseth',      'ivar.strand',    'USR-009', '10.0.1.15', 'Regnskapsmedarbeider ansatt'),
('EVT-023', '2026-03-24 12:15:09', 'GROUP_MODIFIED',   'USR-004',    'dagny.solberg',      'anders.bakke',   'USR-001', '10.0.1.11', 'Test User-rolle tildelt etter QA-opplæring'),
('EVT-024', '2026-03-21 16:45:30', 'USER_CREATED',     'USR-049',    'arne.skistad',       'erik.moen',      'USR-005', '10.0.1.15', 'Seniorkonsulent IT ansatt'),
('EVT-025', '2026-03-20 09:10:17', 'USER_DEACTIVATED', 'USR-EX-009', 'ole.marius.bryn',    'per.magnusson',  'USR-039', '10.0.1.22', 'Konto deaktivert - overgang til konsulent');


-- =============================================================================
-- DATA LOAD: TABELL 3 - governance_snapshot
-- Snapshot #1: tatt 31. mars 2026 (historisk kopi med avvik)
-- Registreres manuelt her for å simulere et historisk innslag
-- =============================================================================

-- Opprett snapshot #1 i registry (historisk, ikke via stored procedure)
INSERT INTO governance_snapshot_registry (snapshot_id, snapshot_taken_at, snapshot_label, snapshot_taken_by, domain_names, tenancy_name, user_count, deviation_count, notes)
VALUES (1, '2026-03-31 00:00:00', 'Periodisk governance-kontroll - mars 2026', 'magnus.aas',
        'Default Domain', 'firma-tenancy',
        63, 7,
        'Automatisk snapshot tatt ved månedsslutt. Inneholder 3 brukere som nå er deaktivert, 3 gruppeendringer og 4 nye brukere i live som mangler i snapshot.');

INSERT INTO governance_snapshot
    (snapshot_id, snapshot_taken_at, snapshot_label, snapshot_taken_by,
     domain_name, tenancy_name,
     user_id, username, email, full_name, department, status, last_logon, created_date,
     grp_admin, grp_user, grp_test_user, grp_developer, deviation_flag, deviation_note)
VALUES
-- Brukere som er like i snapshot og live (ingen avvik)
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-001','anders.bakke','anders.bakke@firma.no','Anders Bakke','IT','active','2026-03-31 07:00:01','2023-02-15',1,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-002','bente.haugen','bente.haugen@firma.no','Bente Haugen','HR','active','2026-03-30 14:12:09','2022-08-01',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-003','christian.vik','christian.vik@firma.no','Christian Vik','Utvikling','active','2026-03-31 06:44:55','2021-11-20',0,0,0,1,0,NULL),
-- AVVIK: dagny.solberg mangler Test User i snapshot
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-004','dagny.solberg','dagny.solberg@firma.no','Dagny Solberg','QA','active','2026-03-29 09:00:11','2024-01-08',0,1,0,0,1,'AVVIK: Mangler Test User-gruppe. Live-data viser grp_test_user=1. Gruppe lagt til 24. mars, men ikke reflektert i snapshot.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-005','erik.moen','erik.moen@firma.no','Erik Moen','IT','active','2026-03-31 07:55:00','2020-06-10',1,0,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-006','frida.lund','frida.lund@firma.no','Frida Lund','Økonomi','active','2026-03-30 13:02:44','2023-09-19',0,1,0,0,0,NULL),
-- AVVIK: gunnar.dahl mangler Test User i snapshot
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-007','gunnar.dahl','gunnar.dahl@firma.no','Gunnar Dahl','Utvikling','active','2026-03-31 10:33:18','2022-03-14',0,0,0,1,1,'AVVIK: Mangler Test User-gruppe. Live-data viser grp_test_user=1. Gruppe lagt til 30. mars etter at snapshot ble tatt.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-008','hanne.nygaard','hanne.nygaard@firma.no','Hanne Nygaard','Salg','active','2026-03-28 15:20:05','2023-05-22',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-009','ivar.strand','ivar.strand@firma.no','Ivar Strand','IT','active','2026-03-31 07:40:30','2019-12-01',1,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-010','jorun.bjork','jorun.bjork@firma.no','Jorun Bjørk','Marked','active','2026-03-27 09:50:22','2024-03-05',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-011','knut.elstad','knut.elstad@firma.no','Knut Elstad','Utvikling','active','2026-03-30 16:14:37','2021-07-15',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-012','lena.thorsen','lena.thorsen@firma.no','Lena Thorsen','QA','active','2026-03-31 06:11:44','2022-11-30',0,1,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-013','magnus.aas','magnus.aas@firma.no','Magnus Aas','Ledelse','active','2026-03-31 07:08:19','2018-04-20',1,0,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-014','nina.hagen','nina.hagen@firma.no','Nina Hagen','HR','active','2026-03-26 12:30:58','2023-01-17',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-015','ole.kristiansen','ole.kristiansen@firma.no','Ole Kristiansen','Utvikling','active','2026-03-30 08:55:03','2020-09-08',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-016','petra.johnsen','petra.johnsen@firma.no','Petra Johnsen','Økonomi','active','2026-03-31 07:45:22','2024-02-14',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-017','rune.svendsen','rune.svendsen@firma.no','Rune Svendsen','QA','active','2026-03-25 10:40:31','2025-01-10',0,0,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-018','sigrid.olsen','sigrid.olsen@firma.no','Sigrid Olsen','Salg','active','2026-03-30 13:48:47','2022-06-28',0,1,0,0,0,NULL),
-- AVVIK: tor.lindqvist mangler Admin i snapshot
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-019','tor.lindqvist','tor.lindqvist@firma.no','Tor Lindqvist','IT','active','2026-03-31 06:58:13','2021-03-01',0,0,0,1,1,'AVVIK: Mangler Admin-gruppe. Live-data viser grp_admin=1. Admin-tilgang gitt 5. april etter forfremmelse.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-020','una.berge','una.berge@firma.no','Una Berge','Marked','active','2026-03-29 11:22:40','2023-07-04',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-021','vegard.lie','vegard.lie@firma.no','Vegard Lie','Utvikling','active','2026-03-30 15:10:26','2020-12-11',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-022','wenche.halvorsen','wenche.halvorsen@firma.no','Wenche Halvorsen','QA','active','2026-03-28 08:05:14','2024-04-01',0,1,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-023','yngvar.roed','yngvar.roed@firma.no','Yngvar Røed','Salg','active','2026-03-30 14:44:58','2022-10-03',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-024','astrid.holt','astrid.holt@firma.no','Astrid Holt','IT','active','2026-03-31 07:32:06','2019-05-27',1,0,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-025','bjorn.naess','bjorn.naess@firma.no','Bjørn Næss','Økonomi','active','2026-03-30 09:30:45','2023-08-16',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-026','cecilie.evensen','cecilie.evensen@firma.no','Cecilie Evensen','Utvikling','active','2026-03-31 06:35:32','2021-09-22',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-027','dag.ottesen','dag.ottesen@firma.no','Dag Ottesen','HR','active','2026-03-27 13:05:20','2024-06-09',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-028','else.vangen','else.vangen@firma.no','Else Vangen','QA','active','2026-03-26 09:15:08','2025-02-03',0,0,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-029','finn.aune','finn.aune@firma.no','Finn Aune','Utvikling','active','2026-03-30 12:28:55','2022-05-18',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-030','gro.sundal','gro.sundal@firma.no','Gro Sundal','Marked','active','2026-03-29 10:10:42','2023-11-14',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-031','halvard.pettersen','halvard.pettersen@firma.no','Halvard Pettersen','Salg','active','2026-03-30 15:55:30','2022-04-07',0,1,0,0,0,NULL),
-- AVVIK: ingrid.strom mangler Admin i snapshot
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-032','ingrid.strom','ingrid.strom@firma.no','Ingrid Strøm','IT','active','2026-03-31 07:50:17','2020-01-13',0,1,0,0,1,'AVVIK: Mangler Admin-gruppe. Live-data viser grp_admin=1. Admin-tilgang gitt 12. april etter rolleendring.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-033','jakob.wold','jakob.wold@firma.no','Jakob Wold','Utvikling','active','2026-03-30 11:15:04','2021-06-02',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-034','katrine.sandvik','katrine.sandvik@firma.no','Katrine Sandvik','Økonomi','active','2026-03-28 14:05:51','2023-12-01',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-035','lars.hegge','lars.hegge@firma.no','Lars Hegge','QA','active','2026-03-30 08:38:28','2024-08-20',0,0,1,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-036','marte.fossheim','marte.fossheim@firma.no','Marte Fossheim','HR','active','2026-03-31 07:00:15','2022-02-25',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-037','nils.granberg','nils.granberg@firma.no','Nils Granberg','Utvikling','active','2026-03-30 14:48:01','2020-10-30',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-038','olaug.fredriksen','olaug.fredriksen@firma.no','Olaug Fredriksen','Marked','active','2026-03-29 12:38:49','2023-04-11',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-039','per.magnusson','per.magnusson@firma.no','Per Magnusson','Ledelse','active','2026-03-31 07:22:36','2018-09-03',1,0,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-040','ragnhild.tvedt','ragnhild.tvedt@firma.no','Ragnhild Tvedt','Salg','active','2026-03-28 09:20:15','2023-06-17',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-041','sverre.holand','sverre.holand@firma.no','Sverre Høland','Utvikling','active','2026-03-30 08:42:23','2022-01-19',0,0,1,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-042','torunn.mikalsen','torunn.mikalsen@firma.no','Torunn Mikalsen','Økonomi','active','2026-03-30 10:05:11','2023-10-08',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-043','ulrik.blix','ulrik.blix@firma.no','Ulrik Blix','Utvikling','active','2026-03-31 06:28:49','2021-04-14',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-044','vilde.eide','vilde.eide@firma.no','Vilde Eide','HR','active','2026-03-27 15:44:38','2024-05-06',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-045','william.garvik','william.garvik@firma.no','William Garvik','QA','active','2026-03-25 13:28:26','2025-03-01',0,0,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-046','xenia.haugen','xenia.haugen@firma.no','Xenia Haugen','Marked','active','2026-03-30 09:40:14','2022-07-22',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-047','yngvild.paulsen','yngvild.paulsen@firma.no','Yngvild Paulsen','Utvikling','active','2026-03-31 06:55:01','2020-05-04',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-048','zara.lindberg','zara.lindberg@firma.no','Zara Lindberg','QA','active','2026-03-29 08:05:17','2023-03-28',0,1,1,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-049','arne.skistad','arne.skistad@firma.no','Arne Skistad','IT','active','2026-03-31 07:40:08','2019-08-12',1,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-050','berit.norseth','berit.norseth@firma.no','Berit Norseth','Økonomi','active','2026-03-30 09:22:55','2022-12-09',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-051','cato.opsahl','cato.opsahl@firma.no','Cato Opsahl','Utvikling','active','2026-03-30 14:02:44','2021-08-17',0,0,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-052','dina.fjelstad','dina.fjelstad@firma.no','Dina Fjelstad','Salg','active','2026-03-28 10:28:33','2023-02-01',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-053','eivind.torbjornsen','eivind.torbjornsen@firma.no','Eivind Torbjørnsen','IT','active','2026-03-31 07:18:22','2020-03-23',1,0,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-054','fanny.rekdal','fanny.rekdal@firma.no','Fanny Rekdal','HR','active','2026-03-29 13:05:11','2023-09-05',0,1,0,0,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-055','geir.kolstad','geir.kolstad@firma.no','Geir Kolstad','Utvikling','active','2026-03-30 10:48:00','2021-12-14',0,1,0,1,0,NULL),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-056','hilde.ormestad','hilde.ormestad@firma.no','Hilde Ørmestad','Marked','active','2026-03-30 09:15:26','2022-09-01',0,1,0,0,0,NULL),
-- AVVIK: disse 3 fantes i snapshot men er nå deaktivert/terminert i live
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-EX-G1','torbjorn.hegdal','torbjorn.hegdal@firma.no','Torbjørn Hegdal','Salg','active','2026-03-30 14:55:00','2021-05-10',0,1,0,0,1,'AVVIK: Bruker fantes i snapshot men er ikke lenger aktiv i live IAM. Deaktivert 13. april - permisjon.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-EX-G2','sissel.kvernmo','sissel.kvernmo@firma.no','Sissel Kvernmo','IT','active','2026-03-29 11:10:00','2020-11-17',1,1,0,0,1,'AVVIK: Bruker fantes i snapshot men er ikke lenger aktiv i live IAM. Deaktivert 8. april - sikkerhetsrevisjon.'),
(1,'2026-03-31 00:00:00','Periodisk governance-kontroll - mars 2026','magnus.aas','Default Domain','firma-tenancy','USR-EX-G3','rolf.bergstrom','rolf.bergstrom@firma.no','Rolf Bergström','Utvikling','active','2026-03-25 16:20:00','2019-03-05',0,0,0,1,1,'AVVIK: Bruker fantes i snapshot men er ikke lenger aktiv i live IAM. Deaktivert 3. april - langvarig fravær.');


-- =============================================================================
-- MIGRATION: Legg til domain_name og tenancy_name i eksisterende databaser
-- Kjør denne seksjonen én gang dersom du oppgraderer fra en tidligere versjon.
-- =============================================================================

-- governance_snapshot: legg til de to nye kolonnene hvis de ikke finnes
ALTER TABLE governance_snapshot
    ADD COLUMN IF NOT EXISTS domain_name  VARCHAR(255) NULL
        COMMENT 'OCI Identity Domain display name'
        AFTER snapshot_taken_by,
    ADD COLUMN IF NOT EXISTS tenancy_name VARCHAR(255) NULL
        COMMENT 'OCI Tenancy display name'
        AFTER domain_name,
    ADD COLUMN IF NOT EXISTS last_failed_logon DATETIME NULL
        COMMENT 'Siste mislykkede innloggingsforsøk'
        AFTER last_logon,
    ADD COLUMN IF NOT EXISTS failed_logons_14d SMALLINT UNSIGNED NOT NULL DEFAULT 0
        COMMENT 'Antall mislykkede innlogginger siste 14 dager'
        AFTER last_failed_logon;

-- Legg til index på de nye kolonnene (feil ignoreres hvis de allerede finnes)
ALTER TABLE governance_snapshot
    ADD INDEX IF NOT EXISTS idx_domain_name  (domain_name),
    ADD INDEX IF NOT EXISTS idx_tenancy_name (tenancy_name);

-- iam_dictionary: legg til innloggingsaktivitet-kolonner
ALTER TABLE iam_dictionary
    ADD COLUMN IF NOT EXISTS last_failed_logon DATETIME NULL
        COMMENT 'Siste mislykkede innloggingsforsøk'
        AFTER last_logon,
    ADD COLUMN IF NOT EXISTS failed_logons_14d SMALLINT UNSIGNED NOT NULL DEFAULT 0
        COMMENT 'Antall mislykkede innlogginger siste 14 dager'
        AFTER last_failed_logon;

ALTER TABLE iam_dictionary
    ADD INDEX IF NOT EXISTS idx_last_failed_logon (last_failed_logon),
    ADD INDEX IF NOT EXISTS idx_failed_logons_14d (failed_logons_14d);

-- governance_snapshot_registry: legg til de to nye kolonnene
ALTER TABLE governance_snapshot_registry
    ADD COLUMN IF NOT EXISTS domain_names  TEXT NULL
        COMMENT 'Komma-separert liste over domener inkludert i snapshot'
        AFTER snapshot_taken_by,
    ADD COLUMN IF NOT EXISTS tenancy_name  VARCHAR(255) NULL
        COMMENT 'OCI Tenancy display name'
        AFTER domain_names;

-- Fylt ut eksisterende rader med placeholder-verdier
UPDATE governance_snapshot          SET domain_name  = 'legacy', tenancy_name = 'legacy' WHERE domain_name  IS NULL;
UPDATE governance_snapshot_registry SET domain_names = 'legacy', tenancy_name = 'legacy' WHERE domain_names IS NULL;

-- user_id i governance_snapshot kan nå inneholde OCI OCIDs (lange strenger).
-- Utvid kolonnen og oppdater UNIQUE KEY hvis nødvendig:
ALTER TABLE governance_snapshot MODIFY COLUMN user_id VARCHAR(255) NOT NULL
    COMMENT 'OCI OCID eller lokal bruker-ID';


-- =============================================================================
-- NYTTIGE SPØRRINGER FOR GOVERNANCE-APPLIKASJONEN
-- =============================================================================

-- 1. Alle avvik i siste snapshot
-- SELECT * FROM governance_snapshot WHERE snapshot_id = 1 AND deviation_flag = 1;

-- 2. Avvik gruppert etter domene (nyttig i multi-domain tenancy)
-- SELECT domain_name, tenancy_name, COUNT(*) AS avvik
-- FROM governance_snapshot
-- WHERE snapshot_id = 1 AND deviation_flag = 1
-- GROUP BY domain_name, tenancy_name ORDER BY avvik DESC;

-- 3. Nye brukere i live som ikke fantes i siste snapshot
-- SELECT live.* FROM iam_dictionary live
-- LEFT JOIN governance_snapshot gs ON live.user_id = gs.user_id AND gs.snapshot_id = 1
-- WHERE live.status = 'active' AND gs.user_id IS NULL;

-- 4. Alle admins i live
-- SELECT user_id, username, full_name, department FROM iam_dictionary WHERE grp_admin = 1 AND status = 'active';

-- 5. Brukere som ikke har logget inn på 30+ dager
-- SELECT user_id, username, full_name, last_logon FROM iam_dictionary
-- WHERE status = 'active' AND last_logon < DATE_SUB(NOW(), INTERVAL 30 DAY);

-- 6. Revisjonslogg for en gitt bruker
-- SELECT * FROM iam_audit_trail WHERE target_user_id = 'USR-032' ORDER BY event_timestamp DESC;

-- 7. Snapshot-historikk med domene og tenancy info
-- SELECT snapshot_id, snapshot_label, snapshot_taken_at, snapshot_taken_by,
--        domain_names, tenancy_name, user_count, deviation_count
-- FROM governance_snapshot_registry ORDER BY snapshot_taken_at DESC;

-- 8. Ta ny snapshot (oppdatert signatur med domene/tenancy-parametre):
-- CALL sp_take_governance_snapshot('Kvartalskontroll Q2-2026', 'magnus.aas',
--                                  'Default Domain, Secondary Domain', 'MinTenancy', @sid);

-- 9. Sammenlign siste snapshot mot live:
-- CALL sp_compare_snapshot_to_live(1);

-- =============================================================================
-- END OF SCRIPT
-- =============================================================================


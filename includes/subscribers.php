<?php
/**
 * Skit Optin — subscriber storage (Einwilligungsnachweis, DSGVO Art. 7).
 *
 * One row per email. Pending rows carry a sha256 token hash (the raw token
 * only ever exists in the confirmation URL). Stored proof: consent wording
 * shown at submit time, timestamp, IP and user agent — the standard set
 * needed to prove a double opt-in.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- custom DOI table; WP has no CRUD API for custom tables.

function skit_table() {
    global $wpdb;
    return $wpdb->prefix . 'skit_optin_subscribers';
}

function skit_table_exists( $table ) {
    global $wpdb;
    return $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) === $table;
}

function skit_create_table() {
    skit_apply_schema( skit_table() );
    update_option( 'skit_optin_db_version', SKIT_OPTIN_DB_VERSION );
}

/**
 * Create the given subscriber table or bring it up to the current schema.
 */
function skit_apply_schema( $table ) {
    global $wpdb;
    $charset = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE {$table} (
        id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
        email varchar(191) NOT NULL,
        status varchar(20) NOT NULL DEFAULT 'pending',
        token_hash char(64) NOT NULL DEFAULT '',
        consent_text text NOT NULL,
        ip_address varchar(45) NOT NULL DEFAULT '',
        user_agent varchar(255) NOT NULL DEFAULT '',
        created_at datetime NOT NULL,
        confirmed_at datetime DEFAULT NULL,
        expires_at datetime NOT NULL,
        ml_synced_at datetime DEFAULT NULL,
        ml_error varchar(255) NOT NULL DEFAULT '',
        interests varchar(255) NOT NULL DEFAULT '',
        PRIMARY KEY  (id),
        UNIQUE KEY email (email),
        KEY status (status),
        KEY token_hash (token_hash)
    ) {$charset};";

    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta( $sql );
}

function skit_client_ip() {
    return sanitize_text_field( wp_unslash( isset( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : '' ) );
}

function skit_find_by_email( $email ) {
    global $wpdb;
    $table = skit_table();
    return $wpdb->get_row( $wpdb->prepare(
        "SELECT * FROM %i WHERE email = %s", $table, $email
    ), ARRAY_A );
}

function skit_find_by_token( $token ) {
    global $wpdb;
    $table = skit_table();
    return $wpdb->get_row( $wpdb->prepare(
        "SELECT * FROM %i WHERE token_hash = %s", $table, hash( 'sha256', $token )
    ), ARRAY_A );
}

/**
 * Insert or refresh a pending signup. Re-subscribing a pending/expired email
 * rotates the token and rewrites the consent proof. Confirmed rows are never
 * touched: the request is unauthenticated and does not prove that it comes
 * from the owner of the address.
 * Returns array( 'id' => int, 'token' => raw token ), id 0 = nothing stored.
 */
function skit_upsert_pending( $email, $consent_text, $interests = array() ) {
    global $wpdb;
    $token   = bin2hex( random_bytes( 32 ) );
    $ttl     = max( 1, (int) skit_opt( 'token_ttl' ) );
    $now     = current_time( 'mysql' );
    $expires = gmdate( 'Y-m-d H:i:s', current_time( 'timestamp' ) + $ttl * HOUR_IN_SECONDS );

    $data = array(
        'email'        => $email,
        'status'       => 'pending',
        'token_hash'   => hash( 'sha256', $token ),
        'consent_text' => $consent_text,
        'ip_address'   => skit_client_ip(),
        'user_agent'   => substr( sanitize_text_field( wp_unslash( isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : '' ) ), 0, 255 ),
        'created_at'   => $now,
        'confirmed_at' => null,
        'expires_at'   => $expires,
        'ml_synced_at' => null,
        'ml_error'     => '',
        'interests'    => implode( ',', skit_sanitize_interests( $interests ) ),
    );

    $existing = skit_find_by_email( $email );
    if ( ! $existing ) {
        $id = $wpdb->insert( skit_table(), $data ) ? (int) $wpdb->insert_id : 0;
    } elseif ( 'confirmed' === $existing['status'] ) {
        $id = 0;
    } else {
        // Status in the WHERE: a confirmation arriving in between wins.
        $where = array( 'id' => (int) $existing['id'], 'status' => $existing['status'] );
        $id    = $wpdb->update( skit_table(), $data, $where ) ? (int) $existing['id'] : 0;
    }

    return array( 'id' => $id, 'token' => $token );
}

function skit_confirm_row( $id ) {
    global $wpdb;
    $wpdb->update( skit_table(), array(
        'status'       => 'confirmed',
        'confirmed_at' => current_time( 'mysql' ),
        'token_hash'   => '',
    ), array( 'id' => (int) $id ) );
}

function skit_mark_sync_result( $id, $result ) {
    global $wpdb;
    if ( is_wp_error( $result ) ) {
        $wpdb->update( skit_table(), array(
            'ml_error' => substr( $result->get_error_message(), 0, 255 ),
        ), array( 'id' => (int) $id ) );
    } else {
        $wpdb->update( skit_table(), array(
            'ml_synced_at' => current_time( 'mysql' ),
            'ml_error'     => '',
        ), array( 'id' => (int) $id ) );
    }
}

/**
 * Daily cron: pending rows past their TTL are marked expired
 * (kept as rows — an expired attempt is still part of the audit trail).
 */
function skit_expire_pending() {
    global $wpdb;
    $table = skit_table();
    if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
        return;
    }
    $wpdb->query( $wpdb->prepare(
        "UPDATE %i SET status = 'expired', token_hash = '' WHERE status = 'pending' AND expires_at < %s",
        $table, current_time( 'mysql' )
    ) );
}

/**
 * Daily cron: retry the provider sync for confirmed rows where the API
 * call failed (or the key was missing). Bounded so a dead API doesn't
 * hammer itself forever — gives up after 7 days.
 */
function skit_retry_provider_sync() {
    global $wpdb;
    $table = skit_table();
    if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
        return;
    }
    $rows = $wpdb->get_results( $wpdb->prepare(
        "SELECT id, email, interests FROM %i
         WHERE status = 'confirmed' AND ml_synced_at IS NULL AND confirmed_at > %s
         LIMIT 20",
        $table,
        gmdate( 'Y-m-d H:i:s', current_time( 'timestamp' ) - 7 * DAY_IN_SECONDS )
    ), ARRAY_A );

    foreach ( $rows as $row ) {
        $interests = '' !== (string) $row['interests'] ? explode( ',', $row['interests'] ) : array();
        skit_mark_sync_result( $row['id'], skit_push_subscriber( $row['email'], $interests ) );
    }
}

function skit_subscriber_counts() {
    global $wpdb;
    $table = skit_table();
    $empty = array( 'pending' => 0, 'confirmed' => 0, 'expired' => 0 );
    if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
        return $empty;
    }
    $rows  = $wpdb->get_results( $wpdb->prepare(
        "SELECT status, COUNT(*) AS n FROM %i GROUP BY status", $table
    ), ARRAY_A );
    $counts = $empty;
    foreach ( $rows as $row ) {
        if ( isset( $counts[ $row['status'] ] ) ) {
            $counts[ $row['status'] ] = (int) $row['n'];
        }
    }
    return $counts;
}

function skit_subscriber_entries( $limit = 100 ) {
    global $wpdb;
    $table = skit_table();
    if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
        return array();
    }
    return $wpdb->get_results( $wpdb->prepare(
        "SELECT id, email, status, consent_text, ip_address, created_at, confirmed_at, ml_synced_at, ml_error, interests
         FROM %i ORDER BY created_at DESC LIMIT %d", $table, (int) $limit
    ), ARRAY_A );
}
// phpcs:enable WordPress.DB.DirectDatabaseQuery

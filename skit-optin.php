<?php
/**
 * Plugin Name: Skit Optin
 * Plugin URI: https://github.com/SaschaKohler/skit-optin
 * Description: Eigenes Double-Opt-In für Newsletter-Signups: gebrandete deutsche Bestätigungsmail aus frei editierbaren Mail-Templates, DSGVO-Einwilligungsnachweis mit Consent-Text, reCAPTCHA v3 + Honeypot. Bestätigte Subscriber werden an den gewählten Provider (MailerLite, Brevo, generischer Webhook) übergeben — deren kostenpflichtiges DOI wird umgangen.
 * Version: 0.7.2
 * Author: Sascha Kohler
 * Author URI: https://diviskit.com
 * License: GPLv2 or later
 * Text Domain: skit-optin
 * Requires at least: 6.2
 * Requires PHP: 7.4
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

if ( ! defined( 'SKIT_OPTIN_VERSION' ) ) {
    define( 'SKIT_OPTIN_VERSION', '0.7.2' );
}
if ( ! defined( 'SKIT_OPTIN_DB_VERSION' ) ) {
    define( 'SKIT_OPTIN_DB_VERSION', '2' );
}
if ( ! defined( 'SKIT_OPTIN_PATH' ) ) {
    define( 'SKIT_OPTIN_PATH', plugin_dir_path( __FILE__ ) );
}
if ( ! defined( 'SKIT_OPTIN_URL' ) ) {
    define( 'SKIT_OPTIN_URL', plugin_dir_url( __FILE__ ) );
}
if ( ! defined( 'SKIT_OPTIN_OPTION' ) ) {
    define( 'SKIT_OPTIN_OPTION', 'skit_optin_options' );
}
if ( ! defined( 'SKIT_OPTIN_TEMPLATES_OPTION' ) ) {
    define( 'SKIT_OPTIN_TEMPLATES_OPTION', 'skit_optin_templates' );
}

require_once SKIT_OPTIN_PATH . 'includes/options.php';
require_once SKIT_OPTIN_PATH . 'includes/subscribers.php';
require_once SKIT_OPTIN_PATH . 'includes/templates.php';
require_once SKIT_OPTIN_PATH . 'includes/mailer.php';
require_once SKIT_OPTIN_PATH . 'includes/providers.php';
require_once SKIT_OPTIN_PATH . 'includes/rest.php';
require_once SKIT_OPTIN_PATH . 'includes/form.php';

if ( is_admin() ) {
    require_once SKIT_OPTIN_PATH . 'includes/admin.php';
}

/**
 * On activation: create the subscriber table, seed the templates option
 * (autoload off — template HTML can be sizeable) and schedule the daily
 * housekeeping event (expire stale pending rows, retry failed syncs).
 */
function skit_activate() {
    skit_migrate_legacy();
    skit_create_table();
    skit_templates_init();
    if ( ! wp_next_scheduled( 'skit_optin_daily' ) ) {
        wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'skit_optin_daily' );
    }
    set_transient( 'skit_optin_activated', 1, MINUTE_IN_SECONDS );
}
register_activation_hook( __FILE__, 'skit_activate' );

function skit_deactivate() {
    wp_clear_scheduled_hook( 'skit_optin_daily' );
}
register_deactivation_hook( __FILE__, 'skit_deactivate' );

/**
 * Daily housekeeping: expire pending tokens past their TTL and retry the
 * provider sync for confirmed rows that never made it to the list.
 */
function skit_daily_tasks() {
    skit_expire_pending();
    skit_retry_provider_sync();
}
add_action( 'skit_optin_daily', 'skit_daily_tasks' );

/**
 * Legacy migrations — the plugin was renamed twice:
 *   sk-mailerlite-doi (<=0.3.0) → diviskit-optin (0.4.x–0.6.x) → skit-optin
 * The newer era runs first, so its data wins if both are still present.
 *
 * Rule for every step: legacy data is only removed once it has verifiably
 * arrived in the current storage. Whatever cannot be merged stays where it is
 * (uninstall.php cleans it up).
 */
function skit_migrate_legacy() {
    skit_migrate_from( 'diviskit_optin_options', 'diviskit_optin_db_version', 'diviskit_optin_templates', 'diviskit_optin_subscribers', 'diviskit_optin_daily' );
    skit_migrate_from( 'skml_doi_options', 'skml_doi_db_version', '', 'skml_subscribers', 'skml_doi_daily' );
}
add_action( 'plugins_loaded', 'skit_migrate_legacy', 1 );

/**
 * Migrate one legacy install: options, templates, subscriber table, cron hook.
 */
function skit_migrate_from( $old_opt, $old_dbv, $old_tpl, $old_table_suffix, $old_cron ) {
    skit_migrate_options( $old_opt );
    if ( '' !== $old_tpl ) {
        skit_migrate_templates( $old_tpl );
    }
    skit_migrate_table( $old_table_suffix );

    // Schema marker only, no user data. Not copied: without a current marker
    // skit_maybe_upgrade() brings the (renamed) table up to date.
    if ( false !== get_option( $old_dbv ) ) {
        delete_option( $old_dbv );
    }

    if ( wp_next_scheduled( $old_cron ) ) {
        wp_clear_scheduled_hook( $old_cron );
        if ( ! wp_next_scheduled( 'skit_optin_daily' ) ) {
            wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'skit_optin_daily' );
        }
    }
}

/**
 * Settings: moved when there are no current ones. Two sets of settings cannot
 * be merged sensibly, so with existing current settings the legacy option is
 * left untouched.
 */
function skit_migrate_options( $old_opt ) {
    $old = get_option( $old_opt );
    if ( false === $old || false !== get_option( SKIT_OPTIN_OPTION ) ) {
        return;
    }
    // The builtin template id 'diviskit' was renamed to 'skit'.
    if ( is_array( $old ) && isset( $old['active_template'] ) && 'diviskit' === $old['active_template'] ) {
        $old['active_template'] = 'skit';
    }
    if ( add_option( SKIT_OPTIN_OPTION, $old ) ) {
        delete_option( $old_opt );
    }
}

/**
 * Mail templates: merged into the current ones. On an id conflict with
 * different markup the current template wins and the legacy one is added as a
 * separate copy.
 */
function skit_migrate_templates( $old_tpl ) {
    $old = get_option( $old_tpl );
    if ( ! is_array( $old ) ) {
        return;
    }
    skit_templates_init();
    $merged = get_option( SKIT_OPTIN_TEMPLATES_OPTION );
    if ( ! is_array( $merged ) ) {
        return;
    }

    foreach ( $old as $id => $tpl ) {
        if ( ! is_array( $tpl ) || ! isset( $tpl['html'] ) ) {
            continue;
        }
        // The builtin template id 'diviskit' was renamed to 'skit'.
        $id = 'diviskit' === $id ? 'skit' : (string) $id;
        if ( isset( $merged[ $id ] ) ) {
            if ( isset( $merged[ $id ]['html'] ) && $merged[ $id ]['html'] === $tpl['html'] ) {
                continue;
            }
            $id             = 'legacy_' . $id;
            $tpl['name']    = ( isset( $tpl['name'] ) ? $tpl['name'] : $id ) . ' (Legacy)';
            $tpl['builtin'] = false;
        }
        $tpl['id']     = $id;
        $merged[ $id ] = $tpl;
    }

    update_option( SKIT_OPTIN_TEMPLATES_OPTION, $merged );
    if ( get_option( SKIT_OPTIN_TEMPLATES_OPTION ) === $merged ) {
        delete_option( $old_tpl );
    }
}

/**
 * Subscribers: rename the legacy table, or merge it when the current table
 * already exists. The rows are consent records, so a legacy row is only
 * deleted once an identical record exists in the current table, and the legacy
 * table is only dropped when it is empty.
 */
function skit_migrate_table( $old_table_suffix ) {
    global $wpdb;
    $old_table = $wpdb->prefix . $old_table_suffix;
    $new_table = skit_table();
    $kept      = (array) get_option( 'skit_optin_legacy_kept', array() );

    if ( in_array( $old_table_suffix, $kept, true ) || ! skit_table_exists( $old_table ) ) {
        return;
    }

    // phpcs:disable WordPress.DB.DirectDatabaseQuery -- one-time schema migration, no WP API equivalent.
    if ( ! skit_table_exists( $new_table ) ) {
        $wpdb->query( $wpdb->prepare( 'RENAME TABLE %i TO %i', $old_table, $new_table ) );
        return;
    }

    // Same columns on both sides (early versions had no "interests").
    skit_apply_schema( $old_table );
    skit_apply_schema( $new_table );

    // Emails missing in the current table. Ids are assigned anew: they are
    // not referenced anywhere and may collide.
    $inserted = $wpdb->query( $wpdb->prepare(
        'INSERT INTO %i (email, status, token_hash, consent_text, ip_address, user_agent, created_at, confirmed_at, expires_at, ml_synced_at, ml_error, interests)
         SELECT o.email, o.status, o.token_hash, o.consent_text, o.ip_address, o.user_agent, o.created_at, o.confirmed_at, o.expires_at, o.ml_synced_at, o.ml_error, o.interests
         FROM %i o LEFT JOIN %i n ON n.email = o.email WHERE n.id IS NULL',
        $new_table, $old_table, $new_table
    ) );
    if ( false === $inserted ) {
        return;
    }

    // Email in both tables: a confirmed record beats an unconfirmed attempt.
    $updated = $wpdb->query( $wpdb->prepare(
        "UPDATE %i n INNER JOIN %i o ON o.email = n.email
         SET n.status = o.status, n.token_hash = o.token_hash, n.consent_text = o.consent_text, n.ip_address = o.ip_address,
             n.user_agent = o.user_agent, n.created_at = o.created_at, n.confirmed_at = o.confirmed_at, n.expires_at = o.expires_at,
             n.ml_synced_at = o.ml_synced_at, n.ml_error = o.ml_error, n.interests = o.interests
         WHERE o.status = 'confirmed' AND n.status <> 'confirmed'",
        $new_table, $old_table
    ) );
    if ( false === $updated ) {
        return;
    }

    // Remove only legacy rows whose proof is present in the current table.
    $deleted = $wpdb->query( $wpdb->prepare(
        'DELETE o FROM %i o INNER JOIN %i n ON n.email = o.email
         WHERE n.status = o.status AND n.consent_text = o.consent_text AND n.ip_address = o.ip_address
           AND n.user_agent = o.user_agent AND n.created_at = o.created_at AND n.confirmed_at <=> o.confirmed_at',
        $old_table, $new_table
    ) );
    if ( false === $deleted ) {
        return;
    }

    $left = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $old_table ) );
    if ( null === $left ) {
        return;
    }
    if ( 0 === (int) $left ) {
        $wpdb->query( $wpdb->prepare( 'DROP TABLE %i', $old_table ) );
    } else {
        // Differing records for the same email: keep them, don't merge again.
        $kept[] = $old_table_suffix;
        update_option( 'skit_optin_legacy_kept', $kept );
    }
    // phpcs:enable WordPress.DB.DirectDatabaseQuery
}

/**
 * Upgrade path: create the table if the plugin was updated without
 * re-activation (e.g. files replaced via ZIP upload).
 */
function skit_maybe_upgrade() {
    if ( get_option( 'skit_optin_db_version' ) !== SKIT_OPTIN_DB_VERSION ) {
        skit_create_table();
    }
}
add_action( 'plugins_loaded', 'skit_maybe_upgrade' );

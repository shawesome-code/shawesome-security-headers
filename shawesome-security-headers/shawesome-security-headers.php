<?php
/**
 * Plugin Name:         shawesome Security Headers – Per-Site Headers for Single Sites and Multisite
 * Plugin URI:          https://github.com/shawesome-code/shawesome-security-headers
 * Description:         Reads the HTTP security headers a site already sends, adds missing ones, sets network minimums and collects Content Security Policy reports.
 * Version:             1.0.0
 * Requires at least:   6.4
 * Requires PHP:        7.4
 * Author:              shawesome
 * Author URI:          https://shawesome.de/
 * License:             GPL-2.0-or-later
 * License URI:         https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:         shawesome-security-headers
 * Domain Path:         /languages
 *
 * Copyright © shawesome.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/*
 * Names stored on sites or sent to browsers. They are fixed: renaming one
 * needs a migration in includes/upgrade.php.
 *
 * - Options of a site: shawesome_sh_settings, shawesome_sh_csp,
 *   shawesome_sh_probe, shawesome_sh_reports_seen,
 *   shawesome_sh_schema, shawesome_sh_preferences.
 * - Network options: shawesome_sh_network, shawesome_sh_csp_network,
 *   shawesome_sh_csp_suggestions,
 *   shawesome_sh_probe_offset, shawesome_sh_probe_queue, shawesome_sh_reports_seen,
 *   shawesome_sh_db_version, shawesome_sh_install (on a single site an
 *   option of the site).
 * - Tables: {base_prefix}shawesome_sh_reports, {base_prefix}shawesome_sh_report_days.
 * - Transients: shawesome_sh_probe_token, shawesome_sh_rate_{minute},
 *   shawesome_sh_csp_invalid_{user}.
 * - Cron hook: shawesome_sh_probe.
 * - REST route: shawesome-sh/v1/report?policy=site|network, in the header of
 *   every page (and of cached pages).
 * - Reporting-Endpoints: shawesome-csp-site, shawesome-csp-network.
 * - Markers in the .htaccess: "shawesome Security Headers: pages" and
 *   "shawesome Security Headers: static files".
 */
define( 'SHAWESOME_SH_VERSION', '1.0.0' );
define( 'SHAWESOME_SH_OPTION', 'shawesome_sh_settings' );
define( 'SHAWESOME_SH_NETWORK_OPTION', 'shawesome_sh_network' );
// Result of the last check of a site. Also names the cron hook, the token
// transient (_token) and the network options of the cron batches (_offset)
// and of the sites queued for a check (_queue).
define( 'SHAWESOME_SH_PROBE_OPTION', 'shawesome_sh_probe' );

/**
 * The headers a site can set, by setting key. The values a site can choose
 * map to their rank: higher is stricter, equal ranks meet the same minimum.
 * The rank is the only source for "stricter than". An empty value leaves the
 * header alone. Headers with an empty default are opt-in: the reset to the
 * recommended values and Site Health leave them alone. The scope is "host"
 * for headers that apply to the whole host
 * (Strict-Transport-Security), "page" for all others. Headers marked as
 * static also matter for files the web server delivers without WordPress.
 * The abbreviation names the header in the list of sites of a network.
 *
 * - frame_options: SAMEORIGIN is the value WordPress uses for the admin and
 *   the login page. ALLOW-FROM is left out, as browsers ignore it.
 * - referrer_policy: the default is the value of the admin and of browsers
 *   without a policy. origin and origin-when-cross-origin are left out: they
 *   share more than the default, without any benefit.
 * - content_type_options: nosniff is the only value the header has.
 * - Content-Security-Policy has its own settings, see includes/csp.php.
 * - The opt-in headers start with no header, even where a value is
 *   recommended: they can lock visitors out or break embedded content.
 *
 * @return array<string, array{header: string, abbr: string, values: array<string, int>, default: string, recommended: string, scope: string, static?: bool}>
 */
function shawesome_sh_headers() {
	return array(
		'frame_options'         => array(
			'header'      => 'X-Frame-Options',
			'abbr'        => 'XFO',
			'values'      => array(
				'SAMEORIGIN' => 1,
				'DENY'       => 2,
				''           => 0,
			),
			'default'     => 'SAMEORIGIN',
			'recommended' => 'SAMEORIGIN',
			'scope'       => 'page',
		),
		'referrer_policy'       => array(
			'header'      => 'Referrer-Policy',
			'abbr'        => 'RP',
			'values'      => array(
				'strict-origin-when-cross-origin' => 2,
				'no-referrer'                     => 4,
				'same-origin'                     => 3,
				'strict-origin'                   => 3,
				'no-referrer-when-downgrade'      => 1,
				'unsafe-url'                      => 0,
				''                                => 0,
			),
			'default'     => 'strict-origin-when-cross-origin',
			'recommended' => 'strict-origin-when-cross-origin',
			'scope'       => 'page',
			'static'      => true,
		),
		'content_type_options'  => array(
			'header'      => 'X-Content-Type-Options',
			'abbr'        => 'XCTO',
			'values'      => array(
				'nosniff' => 1,
				''        => 0,
			),
			'default'     => 'nosniff',
			'recommended' => 'nosniff',
			'scope'       => 'page',
			'static'      => true,
		),
		'strict_transport'      => array(
			'header'      => 'Strict-Transport-Security',
			'abbr'        => 'HSTS',
			'values'      => array(
				'max-age=31536000'                    => 2,
				'max-age=300'                         => 1,
				'max-age=31536000; includeSubDomains' => 3,
				'max-age=63072000; includeSubDomains; preload' => 4,
				''                                    => 0,
			),
			'default'     => '',
			'recommended' => 'max-age=31536000',
			'scope'       => 'host',
			'static'      => true,
		),
		'permissions_policy'    => array(
			'header'      => 'Permissions-Policy',
			'abbr'        => 'PP',
			'values'      => array(
				'camera=(), microphone=(), geolocation=()' => 1,
				'camera=(), microphone=(), geolocation=(), payment=(), usb=()' => 2,
				''                                         => 0,
			),
			'default'     => '',
			'recommended' => 'camera=(), microphone=(), geolocation=()',
			'scope'       => 'page',
		),
		'opener_policy'         => array(
			'header'      => 'Cross-Origin-Opener-Policy',
			'abbr'        => 'COOP',
			'values'      => array(
				'same-origin-allow-popups' => 1,
				'same-origin'              => 2,
				'unsafe-none'              => 0,
				''                         => 0,
			),
			'default'     => '',
			'recommended' => 'same-origin-allow-popups',
			'scope'       => 'page',
		),
		'resource_policy'       => array(
			'header'      => 'Cross-Origin-Resource-Policy',
			'abbr'        => 'CORP',
			'values'      => array(
				'same-site'    => 1,
				'same-origin'  => 2,
				'cross-origin' => 0,
				''             => 0,
			),
			'default'     => '',
			'recommended' => 'same-site',
			'scope'       => 'page',
			'static'      => true,
		),
		'cross_domain_policies' => array(
			'header'      => 'X-Permitted-Cross-Domain-Policies',
			'abbr'        => 'XPCDP',
			'values'      => array(
				'none'            => 3,
				'master-only'     => 2,
				'by-content-type' => 1,
				'by-ftp-filename' => 1,
				'all'             => 0,
				''                => 0,
			),
			'default'     => '',
			'recommended' => 'none',
			'scope'       => 'page',
		),
	);
}

/**
 * Settings of the current site, with the default for each missing or invalid
 * value. Keys of headers that no longer exist are dropped. static_off lists
 * the headers the site sends on its pages but not on static files (see
 * shawesome_sh_static_keys()); empty by default.
 *
 * @return array<string, mixed> Setting key => value, and static_off => setting keys.
 */
function shawesome_sh_get_settings() {
	$saved    = (array) get_option( SHAWESOME_SH_OPTION, array() );
	$settings = array();

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$valid            = isset( $saved[ $key ] ) && is_string( $saved[ $key ] ) && isset( $header['values'][ $saved[ $key ] ] );
		$settings[ $key ] = $valid ? $saved[ $key ] : $header['default'];
	}

	$settings['static_off'] = array_values( array_intersect( shawesome_sh_static_keys(), isset( $saved['static_off'] ) ? (array) $saved['static_off'] : array() ) );

	return $settings;
}

/**
 * Keys of the headers that also matter for static files and that a site can
 * send there through the server configuration: marked as static, for a page,
 * not for the whole host.
 *
 * @return string[]
 */
function shawesome_sh_static_keys() {
	return array_keys(
		wp_list_filter(
			shawesome_sh_headers(),
			array(
				'static' => true,
				'scope'  => 'page',
			)
		)
	);
}

/**
 * Whether the plugin is active for the whole network. The features of the
 * network (minimums, network policy, suggestions, list of sites, one daily
 * check for all sites) only apply then; activated on single sites of a
 * network, each site works on its own, like a single site. Stored network
 * values are kept and apply again after a network activation.
 *
 * @return bool
 */
function shawesome_sh_network_active() {
	if ( ! is_multisite() ) {
		return false;
	}

	if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	return is_plugin_active_for_network( plugin_basename( __FILE__ ) );
}

/**
 * Minimum values of the network, '' for no minimum. Empty on a single site
 * and when the plugin is not active for the whole network.
 * For headers locked to the network (see shawesome_sh_locked_keys()) the
 * value applies as it is.
 *
 * @return array<string, string> Setting key => value.
 */
function shawesome_sh_get_network_settings() {
	$saved    = shawesome_sh_network_active() ? (array) get_site_option( SHAWESOME_SH_NETWORK_OPTION, array() ) : array();
	$settings = array();

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$valid            = isset( $saved[ $key ] ) && is_string( $saved[ $key ] ) && isset( $header['values'][ $saved[ $key ] ] );
		$settings[ $key ] = $valid ? $saved[ $key ] : '';
	}

	return $settings;
}

/**
 * Whether the current site shares the host of the network: a site of a
 * subdirectory network without an own domain, including the main site. Such
 * sites share the origin, so headers for the host and, later, the policy
 * they inherit from the main site apply to all of them.
 *
 * @return bool
 */
function shawesome_sh_shares_network_host() {
	return is_multisite() && ! is_subdomain_install() && 0 === strcasecmp( get_network()->domain, get_site()->domain );
}

/**
 * Keys of the headers the network sets for the current site: headers for the
 * whole host (Strict-Transport-Security) on a site that shares the host of
 * the network, i.e. in a subdirectory network without an own domain. When
 * the plugin is not active for the whole network, the main site sets them
 * for the host instead and the other sites cannot.
 *
 * @return string[]
 */
function shawesome_sh_locked_keys() {
	if ( ! shawesome_sh_shares_network_host() || ( is_main_site() && ! shawesome_sh_network_active() ) ) {
		return array();
	}

	return array_keys( wp_list_filter( shawesome_sh_headers(), array( 'scope' => 'host' ) ) );
}

/**
 * Whether a value meets the minimum of the network: no minimum, or a rank at
 * least as high.
 *
 * @param string $key     Setting key.
 * @param string $value   Value.
 * @param string $minimum Minimum, '' for none.
 * @return bool
 */
function shawesome_sh_meets_minimum( $key, $value, $minimum ) {
	$ranks = shawesome_sh_headers()[ $key ]['values'];

	return '' === $minimum || $ranks[ $value ] >= $ranks[ $minimum ];
}

/**
 * Effective setting per header: the value of the site, raised to the network
 * minimum when it is lower; the value of the network for locked headers.
 *
 * @param array<string, string> $settings Result of shawesome_sh_get_settings().
 * @param array<string, string> $network  Result of shawesome_sh_get_network_settings().
 * @param string[]              $locked   Result of shawesome_sh_locked_keys().
 * @return array<string, array{value: string, network: bool}> By setting key; network is true when the value comes from the network.
 */
function shawesome_sh_effective_settings( $settings, $network, $locked ) {
	$effective = array();

	foreach ( array_keys( shawesome_sh_headers() ) as $key ) {
		$from_network      = in_array( $key, $locked, true ) || ! shawesome_sh_meets_minimum( $key, $settings[ $key ], $network[ $key ] );
		$effective[ $key ] = array(
			'value'   => $from_network ? $network[ $key ] : $settings[ $key ],
			'network' => $from_network,
		);
	}

	return $effective;
}

/**
 * Effective settings of the current site, from its settings and the network.
 * Strict-Transport-Security is only sent on a site with HTTPS; browsers
 * ignore it over HTTP.
 *
 * @return array<string, array{value: string, network: bool}> By setting key.
 */
function shawesome_sh_site_effective() {
	$effective = shawesome_sh_effective_settings( shawesome_sh_get_settings(), shawesome_sh_get_network_settings(), shawesome_sh_locked_keys() );

	if ( ! shawesome_sh_uses_https() ) {
		$effective['strict_transport']['value'] = '';
	}

	return $effective;
}

/**
 * Evaluation of the headers of the current site, from its last check and its
 * effective settings.
 *
 * @return array<string, array{status: string, value: string, conflict: bool, network: bool}> By setting key.
 */
function shawesome_sh_site_evaluation() {
	return shawesome_sh_evaluate( shawesome_sh_get_probe(), shawesome_sh_site_effective() );
}

/**
 * Add the security headers of the current site. The filter only runs on the
 * frontend. Headers set externally (server, CDN, other plugins) are left to
 * them, see shawesome_sh_evaluate(). A probe gets none of the plugin's headers.
 *
 * The preview of the Customizer filters the headers after this and sets
 * SAMEORIGIN itself, so it also works with DENY. The embed template stays
 * open, see shawesome_sh_off_on_embed().
 *
 * @param string[] $headers Headers of the response.
 * @return string[]
 */
function shawesome_sh_filter_headers( $headers ) {
	if ( shawesome_sh_is_probe() ) {
		return $headers;
	}

	$definitions = shawesome_sh_headers();

	foreach ( shawesome_sh_site_evaluation() as $key => $result ) {
		if ( in_array( $result['status'], array( 'plugin', 'dropped' ), true ) && ! ( is_embed() && shawesome_sh_off_on_embed( $definitions[ $key ]['header'] ) ) ) {
			$headers[ $definitions[ $key ]['header'] ] = $result['value'];
		}
	}

	return $headers;
}
add_filter( 'wp_headers', 'shawesome_sh_filter_headers' );

/**
 * Whether a header is left out on the embed template of a post, which is made
 * to be framed by other sites. Used for PHP and the server configuration.
 *
 * @param string $header Header name.
 * @return bool
 */
function shawesome_sh_off_on_embed( $header ) {
	return 'X-Frame-Options' === $header;
}

/**
 * Remove the events of the check and the blocks of the plugin in the
 * .htaccess on deactivation. Deactivated for the whole network (or on a
 * single site): the events of the main site, where they are scheduled, the
 * state of the runs over all sites and both blocks. Deactivated on one site
 * of a network: only the events and the section of that site, and the block
 * for static files when it is the main site, which writes it.
 *
 * @param bool $network_wide Whether the plugin is deactivated for the whole network.
 */
function shawesome_sh_deactivate( $network_wide ) {
	wp_unschedule_hook( SHAWESOME_SH_PROBE_OPTION );

	if ( $network_wide || ! is_multisite() ) {
		delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue' );
		delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset' );
		shawesome_sh_htaccess_remove_all();
		return;
	}

	shawesome_sh_htaccess_drop_site( get_site() );
	if ( is_main_site() ) {
		shawesome_sh_htaccess_put( 'static', array() );
	}
}
register_deactivation_hook( __FILE__, 'shawesome_sh_deactivate' );

require_once __DIR__ . '/includes/probe.php';
require_once __DIR__ . '/includes/csp.php';
require_once __DIR__ . '/includes/reports.php';
require_once __DIR__ . '/includes/settings.php';
require_once __DIR__ . '/includes/htaccess.php';
require_once __DIR__ . '/includes/upgrade.php';

if ( is_admin() ) {
	require_once __DIR__ . '/includes/admin.php';
	require_once __DIR__ . '/includes/admin-csp.php';

	if ( shawesome_sh_network_active() ) {
		require_once __DIR__ . '/includes/network.php';
	}
}

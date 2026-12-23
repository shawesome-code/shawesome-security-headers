<?php
/**
 * The check of the headers a site already sends (probe), its evaluation and
 * the daily check by cron.
 *
 * The probe requests three targets of the site:
 *
 * - pages: the front page with a secret token, so the plugin leaves out its
 *   own headers and only the headers of the server, a CDN or other plugins
 *   remain. The query string also passes most page caches.
 * - live: the front page as visitors get it, to see whether the headers of
 *   the plugin arrive.
 * - static: includes/check.css, served by the web server without WordPress.
 *
 * The result also notes whether the Content Security Policies of the plugin
 * arrive on the live pages (see shawesome_sh_csp_found()).
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Number of sites a cron run checks in a network.
 */
define( 'SHAWESOME_SH_CRON_BATCH', 10 );

/**
 * Deprecated headers: current browsers ignore them, the plugin never sends
 * them and marks them when the server does.
 *
 * @return string[] Header names.
 */
function shawesome_sh_deprecated_headers() {
	return array( 'X-XSS-Protection', 'Expect-CT', 'Public-Key-Pins', 'Feature-Policy' );
}

/**
 * Address of the file the check requests for the headers of static files.
 *
 * @return string
 */
function shawesome_sh_static_url() {
	return plugins_url( 'check.css', __FILE__ );
}

/**
 * Stored result of the last probe of the current site.
 *
 * @return array<string, mixed> Target => array{headers: array<string, string[]>, time: int, error: string, detail: string}, plus time of the last attempt.
 */
function shawesome_sh_get_probe() {
	return (array) get_option( SHAWESOME_SH_PROBE_OPTION, array() );
}

/**
 * Whether the current request is a probe with a valid token. The plugin then
 * sends none of its headers. Misuse only leaves out the plugin's headers in
 * that one response.
 *
 * @return bool
 */
function shawesome_sh_is_probe() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with a secret token.
	if ( ! isset( $_GET['shawesome_sh_probe'] ) ) {
		return false;
	}

	$token = get_transient( SHAWESOME_SH_PROBE_OPTION . '_token' );

	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with a secret token.
	return is_string( $token ) && hash_equals( $token, sanitize_text_field( wp_unslash( $_GET['shawesome_sh_probe'] ) ) );
}

/**
 * Check the headers of the current site and store the result. A target that
 * fails keeps the headers of its last successful check.
 *
 * @return array<string, mixed> The stored result.
 */
function shawesome_sh_run_probe() {
	$token = wp_generate_password( 32, false );
	set_transient( SHAWESOME_SH_PROBE_OPTION . '_token', $token, MINUTE_IN_SECONDS );

	$urls  = array(
		'pages'  => add_query_arg( 'shawesome_sh_probe', $token, home_url( '/' ) ),
		'live'   => home_url( '/' ),
		'static' => shawesome_sh_static_url(),
	);
	$probe = shawesome_sh_get_probe();

	foreach ( $urls as $target => $url ) {
		$previous         = isset( $probe[ $target ] ) ? (array) $probe[ $target ] : array();
		$probe[ $target ] = shawesome_sh_probe_target( $url, $previous );
	}

	delete_transient( SHAWESOME_SH_PROBE_OPTION . '_token' );

	if ( '' === $probe['live']['error'] ) {
		$probe['csp'] = shawesome_sh_csp_found( $probe['live']['headers'] );
	}

	$probe['time'] = time();
	update_option( SHAWESOME_SH_PROBE_OPTION, $probe );

	return $probe;
}

/**
 * Request one target. Redirects are followed on the same host only. The
 * request asks for HTML like a browser: page caches such as Cache Enabler
 * only serve cached pages to such requests, and the check has to see what
 * visitors get.
 *
 * @param string               $url      Address of the target.
 * @param array<string, mixed> $previous Last result of the target.
 * @return array<string, mixed> array{headers: array<string, string[]>, time: int, error: string, detail: string}
 */
function shawesome_sh_probe_target( $url, $previous ) {
	$host = wp_parse_url( $url, PHP_URL_HOST );

	for ( $hops = 0; $hops < 3; $hops++ ) {
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'     => 5,
				'redirection' => 0,
				'headers'     => array( 'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' ),
			)
		);
		$code     = (int) wp_remote_retrieve_response_code( $response );

		if ( is_wp_error( $response ) || $code < 300 || $code >= 400 ) {
			break;
		}

		$location = (string) wp_remote_retrieve_header( $response, 'location' );
		$url      = WP_Http::make_absolute_url( $location, $url );

		if ( 0 !== strcasecmp( (string) $host, (string) wp_parse_url( $url, PHP_URL_HOST ) ) ) {
			return shawesome_sh_probe_failed( $previous, 'redirect', $url );
		}
	}

	if ( is_wp_error( $response ) ) {
		$message = $response->get_error_message();

		if ( false !== stripos( $message, 'timed out' ) ) {
			return shawesome_sh_probe_failed( $previous, 'timeout', $message );
		}

		$error = false === stripos( $message, 'SSL' ) ? 'unreachable' : 'ssl';

		return shawesome_sh_probe_failed( $previous, $error, $message );
	}

	if ( 401 === $code ) {
		return shawesome_sh_probe_failed( $previous, 'auth', '401' );
	}
	if ( 503 === $code ) {
		return shawesome_sh_probe_failed( $previous, 'maintenance', '503' );
	}
	if ( $code >= 300 ) {
		return shawesome_sh_probe_failed( $previous, 'http', (string) $code );
	}

	return array(
		'headers' => shawesome_sh_known_headers( wp_remote_retrieve_headers( $response ) ),
		'time'    => time(),
		'error'   => '',
		'detail'  => '',
	);
}

/**
 * Whether the headers of a response contain the policies of the plugin that
 * are on, as they are now. A policy is found when a header of its name
 * contains it; policies set externally may come on top.
 *
 * On the live target this tells whether the policies arrive; it is stored
 * with the check, so a later change of a policy does not turn the result into
 * a false warning. On the pages target (without the plugin's headers) it
 * tells whether the server configuration sends them, see
 * shawesome_sh_csp_filter_headers().
 *
 * @param array<string, string[]> $live Headers of a response.
 * @return array<string, bool> Policy ("site", "network") => whether it is found.
 */
function shawesome_sh_csp_found( $live ) {
	$result = array();

	foreach ( shawesome_sh_csp_policy_headers() as $type => $headers ) {
		foreach ( $headers as $name => $policy ) {
			$result[ $type ] = isset( $live[ $name ] ) && false !== strpos( implode( ', ', $live[ $name ] ), $policy );
		}
	}

	return $result;
}

/**
 * Result of a failed target: the last headers with the error.
 *
 * @param array<string, mixed> $previous Last result of the target.
 * @param string               $error    Error code.
 * @param string               $detail   Message, HTTP status or address.
 * @return array<string, mixed>
 */
function shawesome_sh_probe_failed( $previous, $error, $detail ) {
	return array_merge(
		array(
			'headers' => array(),
			'time'    => 0,
		),
		$previous,
		array(
			'error'  => $error,
			'detail' => $detail,
		)
	);
}

/**
 * The headers of a response the plugin knows, by their name in
 * shawesome_sh_headers(). A header sent more than once has several values.
 *
 * @param \WpOrg\Requests\Utility\CaseInsensitiveDictionary|array<string, string|string[]> $headers Headers of the response.
 * @return array<string, string[]> Header name => values.
 */
function shawesome_sh_known_headers( $headers ) {
	$names = array_merge(
		array_column( shawesome_sh_headers(), 'header' ),
		shawesome_sh_csp_header_names(),
		shawesome_sh_deprecated_headers()
	);
	$known = array();

	foreach ( $names as $name ) {
		if ( isset( $headers[ $name ] ) ) {
			$known[ $name ] = array_values( (array) $headers[ $name ] );
		}
	}

	return $known;
}

/**
 * Status of each header on the pages of the site, from the effective settings
 * and the last probe:
 *
 * - external: set by the server, a CDN or another plugin; the plugin does not send it
 * - plugin: the plugin sends it
 * - dropped: the plugin sends it, but it does not reach visitors (page cache, server)
 * - missing: nobody sends it
 *
 * Without a successful check of the live pages, every header the plugin can
 * send counts as sent.
 *
 * The plugin's value comes from the network when network is true.
 *
 * @param array<string, mixed>                               $probe     Result of shawesome_sh_get_probe().
 * @param array<string, array{value: string, network: bool}> $effective Result of shawesome_sh_effective_settings().
 * @return array<string, array{status: string, value: string, conflict: bool, network: bool}> By setting key.
 */
function shawesome_sh_evaluate( $probe, $effective ) {
	$pages  = isset( $probe['pages']['headers'] ) ? $probe['pages']['headers'] : array();
	$live   = empty( $probe['live']['time'] ) ? null : $probe['live']['headers'];
	$result = array();

	foreach ( shawesome_sh_headers() as $key => $header ) {
		$name = $header['header'];

		if ( ! empty( $pages[ $name ] ) ) {
			$values = array_unique( $pages[ $name ] );
			$status = 'external';
			$value  = implode( ', ', $values );
		} elseif ( '' === $effective[ $key ]['value'] ) {
			$values = array();
			$status = 'missing';
			$value  = '';
		} else {
			$values = array( $effective[ $key ]['value'] );
			$status = null !== $live && empty( $live[ $name ] ) ? 'dropped' : 'plugin';
			$value  = $effective[ $key ]['value'];
		}

		$result[ $key ] = array(
			'status'   => $status,
			'value'    => $value,
			'conflict' => count( $values ) > 1,
			'network'  => in_array( $status, array( 'plugin', 'dropped' ), true ) && $effective[ $key ]['network'],
		);
	}

	return $result;
}

/**
 * Schedule the daily check: on the main site for all sites when the plugin is
 * active for the whole network, otherwise on each site for itself. A site
 * that no longer checks itself, after a network activation, drops its event.
 * The first run is due after an hour, not right away: it requests the site
 * itself, which must not hold up the requests that follow the activation on
 * servers with a single worker. Until a check finds a header set with
 * Apache's "Header always set", the plugin sends it a second time; "Check
 * now" checks at once.
 */
function shawesome_sh_schedule() {
	$own  = is_main_site() || ! shawesome_sh_network_active();
	$next = wp_next_scheduled( SHAWESOME_SH_PROBE_OPTION );

	if ( $own && ! $next ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', SHAWESOME_SH_PROBE_OPTION );
	} elseif ( ! $own && $next ) {
		wp_unschedule_hook( SHAWESOME_SH_PROBE_OPTION );
	}
}
add_action( 'init', 'shawesome_sh_schedule' );

/**
 * The daily check. Active for the whole network, it runs on the main site,
 * handles SHAWESOME_SH_CRON_BATCH sites per run and schedules the next run
 * until all sites are done; otherwise each site checks itself. With the
 * automatic checks off it checks nothing; the cron stays scheduled for the
 * cleanup of the reports. Runs with the argument "queue" check the sites
 * queued by an admin instead (see shawesome_sh_queue_probes()).
 *
 * @param string $run "queue" for queued sites, '' for the check of all sites.
 */
function shawesome_sh_cron( $run = '' ) {
	if ( 'queue' === $run ) {
		shawesome_sh_cron_queue();
		return;
	}

	if ( ! shawesome_sh_get_install()['check'] ) {
		delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset' );
		return;
	}

	if ( ! shawesome_sh_network_active() ) {
		shawesome_sh_run_probe();
		return;
	}

	// An event a site scheduled before the network activation.
	if ( ! is_main_site() ) {
		return;
	}

	$offset = (int) get_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset', 0 );
	$sites  = get_sites(
		array(
			'fields'   => 'ids',
			'number'   => SHAWESOME_SH_CRON_BATCH,
			'offset'   => $offset,
			'orderby'  => 'id',
			'archived' => 0,
			'deleted'  => 0,
			'spam'     => 0,
		)
	);

	foreach ( $sites as $site_id ) {
		switch_to_blog( $site_id );
		shawesome_sh_run_probe();
		restore_current_blog();
	}

	if ( count( $sites ) < SHAWESOME_SH_CRON_BATCH ) {
		delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset' );
		return;
	}

	update_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset', $offset + SHAWESOME_SH_CRON_BATCH );
	wp_schedule_single_event( time() + MINUTE_IN_SECONDS, SHAWESOME_SH_PROBE_OPTION );
}
add_action( SHAWESOME_SH_PROBE_OPTION, 'shawesome_sh_cron' );

/**
 * Queue sites of the network for a check by the cron, SHAWESOME_SH_CRON_BATCH
 * per run, so a check of many sites does not run in one request. The runs
 * have their own event (argument "queue"), apart from the daily check.
 *
 * @param int[] $site_ids Site IDs.
 */
function shawesome_sh_queue_probes( $site_ids ) {
	$queue = (array) get_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue', array() );

	update_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue', array_values( array_unique( array_map( 'intval', array_merge( $queue, $site_ids ) ) ) ) );
	wp_schedule_single_event( time(), SHAWESOME_SH_PROBE_OPTION, array( 'queue' ) );
}

/**
 * Check the next SHAWESOME_SH_CRON_BATCH queued sites, also with the
 * automatic checks off, as an admin asked for them. The next run follows a
 * minute later while sites are queued.
 */
function shawesome_sh_cron_queue() {
	$queue = array_map( 'intval', (array) get_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue', array() ) );

	foreach ( array_splice( $queue, 0, SHAWESOME_SH_CRON_BATCH ) as $site_id ) {
		if ( get_site( $site_id ) ) {
			switch_to_blog( $site_id );
			shawesome_sh_run_probe();
			restore_current_blog();
		}
	}

	if ( ! $queue ) {
		delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue' );
		return;
	}

	update_site_option( SHAWESOME_SH_PROBE_OPTION . '_queue', $queue );
	wp_schedule_single_event( time() + MINUTE_IN_SECONDS, SHAWESOME_SH_PROBE_OPTION, array( 'queue' ) );
}

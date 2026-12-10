<?php
/**
 * Reports of Content Security Policy violations: the public endpoint, the
 * table they are summarized in, and their retention.
 *
 * A report is stored as a row per site, policy, directive and blocked origin
 * with a counter, the first and last time it occurred and up to
 * SHAWESOME_SH_REPORT_PAGES pages it occurred on (paths of the own host,
 * without query string). No IP address is stored. A second table counts the
 * reports per site, day and policy for the chart of the Reports tab, and the
 * reports dropped by the limit per minute.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Limits of the endpoint and of the retention.
 */
define( 'SHAWESOME_SH_REPORT_MAX_BYTES', 65536 );
define( 'SHAWESOME_SH_REPORTS_PER_MINUTE', 60 );
// Default retention, see shawesome_sh_retention_choices().
define( 'SHAWESOME_SH_REPORT_DAYS', 30 );
define( 'SHAWESOME_SH_REPORT_PAGES', 10 );
define( 'SHAWESOME_SH_REPORT_ROWS', 1000 );

/**
 * Name of the table, shared by all sites of a network.
 *
 * @return string
 */
function shawesome_sh_reports_table() {
	global $wpdb;

	return $wpdb->base_prefix . 'shawesome_sh_reports';
}

/**
 * Name of the table with the reports per day, shared by all sites.
 *
 * @return string
 */
function shawesome_sh_report_days_table() {
	global $wpdb;

	return $wpdb->base_prefix . 'shawesome_sh_report_days';
}

/**
 * Address of the endpoint for a policy of the current site.
 *
 * @param string $policy "site" or "network".
 * @return string
 */
function shawesome_sh_report_url( $policy ) {
	return add_query_arg( 'policy', $policy, rest_url( 'shawesome-sh/v1/report' ) );
}

/**
 * Register the endpoint. It is public, as browsers send reports without
 * authentication.
 */
function shawesome_sh_register_route() {
	register_rest_route(
		'shawesome-sh/v1',
		'/report',
		array(
			'methods'             => 'POST',
			'callback'            => 'shawesome_sh_receive_report',
			'permission_callback' => '__return_true',
		)
	);
}
add_action( 'rest_api_init', 'shawesome_sh_register_route' );

/**
 * Receive reports in both formats: report-uri (application/csp-report, one
 * report) and report-to (application/reports+json, a list). Reports for a
 * policy that is off, for documents of other hosts and from browser
 * extensions are dropped.
 *
 * @param WP_REST_Request $request Request.
 * @return WP_REST_Response
 */
function shawesome_sh_receive_report( $request ) {
	$body = $request->get_body();
	if ( strlen( $body ) > SHAWESOME_SH_REPORT_MAX_BYTES ) {
		return new WP_REST_Response( null, 413 );
	}

	$policy = $request->get_param( 'policy' );
	if ( ! in_array( $policy, array( 'site', 'network' ), true ) || ( 'site' === $policy && ! shawesome_sh_get_preferences()['reports'] ) ) {
		return new WP_REST_Response( null, 204 );
	}

	if ( ! shawesome_sh_count_report( 0 ) ) {
		shawesome_sh_count_day( $policy, 'dropped', 1 );
		return new WP_REST_Response( null, 429 );
	}

	$csp  = 'network' === $policy ? shawesome_sh_get_csp_network() : shawesome_sh_get_csp();
	$data = json_decode( $body, true );

	if ( '' === $csp['mode'] || ! is_array( $data ) ) {
		return new WP_REST_Response( null, 204 );
	}

	$reports = isset( $data['csp-report'] ) ? array( $data['csp-report'] ) : wp_list_pluck( wp_list_filter( $data, array( 'type' => 'csp-violation' ) ), 'body' );
	$counts  = array(
		'hits'    => 0,
		'dropped' => 0,
	);

	foreach ( $reports as $report ) {
		$row = is_array( $report ) ? shawesome_sh_parse_report( $report, (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) : null;

		if ( ! $row ) {
			continue;
		}

		if ( shawesome_sh_count_report( 1 ) ) {
			shawesome_sh_store_report( $policy, $row['directive'], $row['blocked'], $row['page'] );
			++$counts['hits'];
		} else {
			++$counts['dropped'];
		}
	}

	foreach ( array_filter( $counts ) as $column => $amount ) {
		shawesome_sh_count_day( $policy, $column, $amount );
	}

	return new WP_REST_Response( null, 204 );
}

/**
 * Count reports against the limit per minute of the current site. A request
 * can carry many reports, so each stored report counts.
 *
 * @param int $amount Reports to add; 0 only checks the limit.
 * @return bool Whether the limit was not reached before.
 */
function shawesome_sh_count_report( $amount ) {
	$key   = 'shawesome_sh_rate_' . (int) floor( time() / MINUTE_IN_SECONDS );
	$count = (int) get_transient( $key );

	if ( $count >= SHAWESOME_SH_REPORTS_PER_MINUTE ) {
		return false;
	}

	if ( $amount ) {
		set_transient( $key, $count + $amount, 2 * MINUTE_IN_SECONDS );
	}

	return true;
}

/**
 * Count reports of the current site for today (in the time zone of the
 * site): stored ones (hits) or ones dropped by the limit per minute.
 *
 * @param string $policy "site" or "network".
 * @param string $column "hits" or "dropped".
 * @param int    $amount Number of reports.
 */
function shawesome_sh_count_day( $policy, $column, $amount ) {
	global $wpdb;

	$column = 'dropped' === $column ? 'dropped' : 'hits';

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, written once per request.
	$wpdb->query( $wpdb->prepare( 'INSERT INTO %i (blog_id, day, policy, %i) VALUES (%d, %s, %s, %d) ON DUPLICATE KEY UPDATE %i = %i + %d', shawesome_sh_report_days_table(), $column, get_current_blog_id(), wp_date( 'Y-m-d' ), $policy, $amount, $column, $column, $amount ) );
}

/**
 * Reports per day of the last days, including today, of a site or of all
 * sites. Days without reports are included.
 *
 * @param int    $blog_id Site ID, 0 for all sites.
 * @param string $policy  "site", "network" or '' for both.
 * @param int    $count   Number of days.
 * @return array<string, array{hits: int, dropped: int}> Day (Y-m-d) => counts, oldest first.
 */
function shawesome_sh_get_report_days( $blog_id, $policy, $count ) {
	global $wpdb;

	$days = array();

	for ( $i = $count - 1; $i >= 0; $i-- ) {
		$days[ wp_date( 'Y-m-d', time() - $i * DAY_IN_SECONDS ) ] = array(
			'hits'    => 0,
			'dropped' => 0,
		);
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
	$rows = $wpdb->get_results( $wpdb->prepare( "SELECT day, SUM(hits) AS hits, SUM(dropped) AS dropped FROM %i WHERE ( %d = 0 OR blog_id = %d ) AND ( %s = '' OR policy = %s ) AND day >= %s GROUP BY day", shawesome_sh_report_days_table(), $blog_id, $blog_id, $policy, $policy, array_key_first( $days ) ) );

	foreach ( $rows as $row ) {
		if ( isset( $days[ $row->day ] ) ) {
			$days[ $row->day ] = array(
				'hits'    => (int) $row->hits,
				'dropped' => (int) $row->dropped,
			);
		}
	}

	return $days;
}

/**
 * Directive, blocked origin and page of a report, or null if it is dropped.
 * Both formats are read; directives like script-src-elem count as
 * script-src. Only the origin of a blocked address and the path of the page
 * are kept, without query string or fragment.
 *
 * @param array<string, mixed> $report Report in either format.
 * @param string               $host   Host of the site.
 * @return array{directive: string, blocked: string, page: string}|null
 */
function shawesome_sh_parse_report( $report, $host ) {
	$field = function ( $names ) use ( $report ) {
		foreach ( $names as $name ) {
			if ( isset( $report[ $name ] ) && is_string( $report[ $name ] ) ) {
				return $report[ $name ];
			}
		}
		return '';
	};

	$directive = strtolower( strtok( $field( array( 'effectiveDirective', 'effective-directive', 'violated-directive' ) ) . ' ', ' ' ) );
	$blocked   = $field( array( 'blockedURL', 'blocked-uri' ) );
	$document  = $field( array( 'documentURL', 'document-uri' ) );
	$source    = $field( array( 'sourceFile', 'source-file' ) );
	$directive = (string) preg_replace( '/-(elem|attr)$/', '', $directive );

	if ( ! preg_match( '/^[a-z-]{1,64}$/', $directive ) || 0 !== strcasecmp( (string) wp_parse_url( $document, PHP_URL_HOST ), $host ) ) {
		return null;
	}

	foreach ( array( $blocked, $source ) as $address ) {
		if ( preg_match( '/^(chrome|moz|safari|safari-web|ms-browser)-extension:/i', $address ) ) {
			return null;
		}
	}

	$parts = wp_parse_url( $blocked );
	if ( isset( $parts['scheme'], $parts['host'] ) ) {
		$blocked = strtolower( $parts['scheme'] . '://' . $parts['host'] ) . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' );
	} elseif ( preg_match( '/^([a-z][a-z0-9+.-]*):/i', $blocked, $match ) ) {
		$blocked = strtolower( $match[1] ) . ':';
	} elseif ( in_array( $blocked, array( 'data', 'blob' ), true ) ) {
		// Browsers report these schemes without the colon.
		$blocked .= ':';
	} elseif ( ! in_array( $blocked, array( 'inline', 'eval', 'wasm-eval', 'trusted-types-policy', 'trusted-types-sink' ), true ) ) {
		return null;
	}

	// The column is ASCII; browsers report hosts in punycode.
	if ( preg_match( '/[^\x21-\x7e]/', $blocked ) ) {
		return null;
	}

	$path = wp_parse_url( $document, PHP_URL_PATH );

	return array(
		'directive' => $directive,
		'blocked'   => substr( $blocked, 0, 191 ),
		'page'      => substr( is_string( $path ) && '' !== $path ? $path : '/', 0, 255 ),
	);
}

/**
 * Add a report to its row, or create the row. The page is added to the
 * pages of the row (one per line) unless it is there already or the row has
 * SHAWESOME_SH_REPORT_PAGES pages. A site with SHAWESOME_SH_REPORT_ROWS rows
 * gets no new rows, as forged reports could otherwise fill the table; its
 * existing rows still count.
 *
 * @param string $policy    "site" or "network".
 * @param string $directive Directive.
 * @param string $blocked   Blocked origin or keyword.
 * @param string $page      Path of the page.
 */
function shawesome_sh_store_report( $policy, $directive, $blocked, $page ) {
	global $wpdb;

	$table   = shawesome_sh_reports_table();
	$blog_id = get_current_blog_id();
	$now     = current_time( 'mysql', true );

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, checked once per report.
	$full = (int) $wpdb->get_var(
		$wpdb->prepare(
			'SELECT ( SELECT COUNT(*) FROM %i WHERE blog_id = %d ) >= %d AND NOT EXISTS ( SELECT 1 FROM %i WHERE blog_id = %d AND policy = %s AND directive = %s AND blocked = %s )',
			$table,
			$blog_id,
			SHAWESOME_SH_REPORT_ROWS,
			$table,
			$blog_id,
			$policy,
			$directive,
			$blocked
		)
	);

	if ( $full ) {
		return;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, written once per report.
	$wpdb->query(
		$wpdb->prepare(
			"INSERT INTO %i (blog_id, policy, directive, blocked, count, first_seen, last_seen, pages) VALUES (%d, %s, %s, %s, 1, %s, %s, %s)
			ON DUPLICATE KEY UPDATE count = count + 1, last_seen = VALUES(last_seen),
			pages = IF( pages = '', VALUES(pages), IF( LOCATE( CONCAT( '\n', VALUES(pages), '\n' ), CONCAT( '\n', pages, '\n' ) ) > 0 OR LENGTH( pages ) - LENGTH( REPLACE( pages, '\n', '' ) ) >= %d, pages, CONCAT( pages, '\n', VALUES(pages) ) ) )",
			$table,
			$blog_id,
			$policy,
			$directive,
			$blocked,
			$now,
			$now,
			$page,
			SHAWESOME_SH_REPORT_PAGES - 1
		)
	);
}

/**
 * Reports of a site or of all sites, the most recent first. Empty filter
 * values match all rows.
 *
 * @param int                                                                 $blog_id Site ID, 0 for all sites.
 * @param array{policy: string, directive: string, days: int, search: string} $filter  Policy, directive, period in days (0 for all) and search in origins and pages.
 * @return array<int, object>
 */
function shawesome_sh_get_reports( $blog_id, $filter ) {
	global $wpdb;

	$like = '%' . $wpdb->esc_like( $filter['search'] ) . '%';

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
	return $wpdb->get_results(
		$wpdb->prepare(
			"SELECT * FROM %i WHERE ( %d = 0 OR blog_id = %d ) AND ( %s = '' OR policy = %s ) AND ( %s = '' OR directive = %s ) AND ( %d = 0 OR last_seen >= %s ) AND ( %s = '' OR blocked LIKE %s OR pages LIKE %s ) ORDER BY last_seen DESC LIMIT 5000",
			shawesome_sh_reports_table(),
			$blog_id,
			$blog_id,
			$filter['policy'],
			$filter['policy'],
			$filter['directive'],
			$filter['directive'],
			$filter['days'],
			gmdate( 'Y-m-d H:i:s', time() - $filter['days'] * DAY_IN_SECONDS ),
			$filter['search'],
			$like,
			$like
		)
	);
}

/**
 * A report of the current site, or null.
 *
 * @param int $id Report ID.
 * @return object|null
 */
function shawesome_sh_get_report( $id ) {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
	return $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %i WHERE id = %d AND blog_id = %d', shawesome_sh_reports_table(), $id, get_current_blog_id() ) );
}

/**
 * Set the status of a report: open, accepted or ignored.
 *
 * @param int    $id     Report ID.
 * @param string $status Status.
 */
function shawesome_sh_set_report_status( $id, $status ) {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
	$wpdb->update( shawesome_sh_reports_table(), array( 'status' => $status ), array( 'id' => $id ), array( '%s' ), array( '%d' ) );
}

/**
 * Delete reports older than the retention period of their site (by their
 * last occurrence) and the counts of older days. Runs with the daily check
 * cron, also when the automatic checks are off.
 */
function shawesome_sh_delete_old_reports() {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, cleanup.
	$blog_ids = $wpdb->get_col( $wpdb->prepare( 'SELECT blog_id FROM %i UNION SELECT blog_id FROM %i', shawesome_sh_reports_table(), shawesome_sh_report_days_table() ) );

	foreach ( array_map( 'intval', $blog_ids ) as $blog_id ) {
		$days = shawesome_sh_get_preferences( $blog_id )['report_days'];

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, cleanup.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE blog_id = %d AND last_seen < %s', shawesome_sh_reports_table(), $blog_id, gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, cleanup.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE blog_id = %d AND day < %s', shawesome_sh_report_days_table(), $blog_id, gmdate( 'Y-m-d', time() - ( $days + 1 ) * DAY_IN_SECONDS ) ) );
	}
}
add_action( SHAWESOME_SH_PROBE_OPTION, 'shawesome_sh_delete_old_reports' );

/**
 * Delete the reports of a site that is deleted from the network.
 *
 * @param WP_Site $site Deleted site.
 */
function shawesome_sh_delete_site_reports( $site ) {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, cleanup.
	$wpdb->delete( shawesome_sh_reports_table(), array( 'blog_id' => (int) $site->blog_id ), array( '%d' ) );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table, cleanup.
	$wpdb->delete( shawesome_sh_report_days_table(), array( 'blog_id' => (int) $site->blog_id ), array( '%d' ) );
}
add_action( 'wp_delete_site', 'shawesome_sh_delete_site_reports' );

/**
 * Open reports first seen after a time, of a site or of all sites.
 *
 * @param int $blog_id Site ID, 0 for all sites.
 * @param int $since   Unix time.
 * @return array<int, object>
 */
function shawesome_sh_new_reports( $blog_id, $since ) {
	global $wpdb;

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
	return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE ( %d = 0 OR blog_id = %d ) AND status = 'open' AND first_seen > %s ORDER BY count DESC LIMIT 50", shawesome_sh_reports_table(), $blog_id, $blog_id, gmdate( 'Y-m-d H:i:s', $since ) ) );
}

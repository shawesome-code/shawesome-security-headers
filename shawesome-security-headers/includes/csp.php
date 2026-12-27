<?php
/**
 * Content Security Policy: the policy of the network and the policy of each
 * site, each with its own mode, sent as separate policies.
 *
 * Browsers apply every policy they get, so a site cannot weaken the policy of
 * the network. The network policy only has hardening directives without an
 * allowlist; the site policy has the allowlist. Policies set externally stay
 * as they are; the plugin adds its own.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SHAWESOME_SH_CSP_OPTION', 'shawesome_sh_csp' );
define( 'SHAWESOME_SH_CSP_NETWORK_OPTION', 'shawesome_sh_csp_network' );
define( 'SHAWESOME_SH_CSP_SUGGESTIONS_OPTION', 'shawesome_sh_csp_suggestions' );

/**
 * Modes of a policy. Off is the default: the plugin sends no policy until an
 * admin turns it on. Report-only blocks nothing.
 *
 * @return string[]
 */
function shawesome_sh_csp_modes() {
	return array( '', 'report-only', 'enforce' );
}

/**
 * Directives of the site policy, with the sources a site starts with. An
 * empty value leaves the directive out. Without nonces, WordPress needs
 * 'unsafe-inline' for its own inline scripts and styles.
 *
 * @return array<string, string> Directive => sources.
 */
function shawesome_sh_csp_directives() {
	return array(
		'default-src'     => "'self'",
		'script-src'      => "'self' 'unsafe-inline'",
		'style-src'       => "'self' 'unsafe-inline'",
		'img-src'         => "'self' data:",
		'font-src'        => "'self' data:",
		'connect-src'     => '',
		'media-src'       => '',
		'frame-src'       => '',
		'worker-src'      => '',
		'manifest-src'    => '',
		'object-src'      => "'none'",
		'base-uri'        => "'self'",
		'form-action'     => '',
		'frame-ancestors' => '',
	);
}

/**
 * Directives of the network policy with the values to choose from (besides
 * leaving the directive out), and the value a network starts with. Only
 * hardening directives without an allowlist, so they suit every site.
 *
 * @return array<string, array{values: string[], default: string}>
 */
function shawesome_sh_csp_network_directives() {
	return array(
		'object-src'                => array(
			'values'  => array( "'none'" ),
			'default' => "'none'",
		),
		'base-uri'                  => array(
			'values'  => array( "'self'" ),
			'default' => "'self'",
		),
		'upgrade-insecure-requests' => array(
			'values'  => array( 'on' ),
			'default' => '',
		),
		'frame-ancestors'           => array(
			'values'  => array( "'self'", "'none'" ),
			'default' => '',
		),
	);
}

/**
 * Source a report suggests for the site policy, or null. Only origins and the
 * schemes data: and blob: are suggested, for directives of the site policy.
 * Keywords such as 'unsafe-inline' or 'unsafe-eval', and *, are never
 * suggested: inline code and eval need code changes or a conscious decision.
 * Reports can be forged, so a source that is not valid is never suggested.
 *
 * @param string $policy    "site" or "network".
 * @param string $directive Directive of the report.
 * @param string $blocked   Blocked origin or keyword.
 * @return array{directive: string, source: string}|null
 */
function shawesome_sh_csp_suggestion( $policy, $directive, $blocked ) {
	$origin = preg_match( '~^[a-z][a-z0-9+.-]*://[^/*]+$~', $blocked ) || in_array( $blocked, array( 'data:', 'blob:' ), true );

	if ( 'site' !== $policy || ! $origin || ! array_key_exists( $directive, shawesome_sh_csp_directives() ) || ! shawesome_sh_csp_valid_source( $directive, $blocked ) ) {
		return null;
	}

	return array(
		'directive' => $directive,
		'source'    => $blocked,
	);
}

/**
 * Whether the site policy already allows what a report blocked: the origin or
 * its scheme is a source of the directive (or of default-src, for a fetch
 * directive that is not set), or the directive has the keyword for inline
 * code or eval. Browsers ignore 'unsafe-inline' next to a hash or
 * 'strict-dynamic', so it does not count then.
 *
 * @param array<string, string> $directives Directives of the site policy.
 * @param string                $directive  Directive of the report.
 * @param string                $blocked    Blocked origin or keyword.
 * @return bool
 */
function shawesome_sh_csp_allows( $directives, $directive, $blocked ) {
	$value = isset( $directives[ $directive ] ) ? $directives[ $directive ] : '';
	if ( '' === $value && '-src' === substr( $directive, -4 ) ) {
		$value = $directives['default-src'];
	}

	$sources  = array_map( 'strtolower', (array) preg_split( '/ +/', $value, -1, PREG_SPLIT_NO_EMPTY ) );
	$keywords = array(
		'inline'    => "'unsafe-inline'",
		'eval'      => "'unsafe-eval'",
		'wasm-eval' => "'wasm-unsafe-eval'",
	);

	if ( isset( $keywords[ $blocked ] ) ) {
		$ignored = 'inline' === $blocked && ( in_array( "'strict-dynamic'", $sources, true ) || preg_grep( '/^\'sha(256|384|512)-/', $sources ) );

		return ! $ignored && in_array( $keywords[ $blocked ], $sources, true );
	}

	$scheme = strtok( $blocked, ':' ) . ':';

	return in_array( $blocked, $sources, true ) || in_array( $scheme, $sources, true );
}

/**
 * Open reports the current policy of the site does not allow yet. Reports of
 * the network policy stay open until they are ignored or deleted.
 *
 * @param array<int, object>    $reports    Reports.
 * @param array<string, string> $directives Directives of the site policy.
 * @return array<int, object>
 */
function shawesome_sh_open_reports( $reports, $directives ) {
	return array_filter(
		$reports,
		function ( $report ) use ( $directives ) {
			return 'open' === $report->status && ! ( 'site' === $report->policy && shawesome_sh_csp_allows( $directives, $report->directive, $report->blocked ) );
		}
	);
}

/**
 * Directives with a source added. A directive that is not set starts with the
 * sources of default-src, which applied to it before, so nothing that was
 * allowed gets blocked.
 *
 * @param array<string, string> $directives Directive => sources.
 * @param string                $directive  Directive.
 * @param string                $source     Source.
 * @return array<string, string>
 */
function shawesome_sh_csp_add_source( $directives, $directive, $source ) {
	$sources = preg_split( '/ +/', '' === $directives[ $directive ] ? $directives['default-src'] : $directives[ $directive ], -1, PREG_SPLIT_NO_EMPTY );
	$sources = array_diff( false === $sources ? array() : $sources, array( "'none'" ) );

	if ( ! in_array( $source, $sources, true ) ) {
		$sources[] = $source;
	}

	$directives[ $directive ] = implode( ' ', $sources );

	return $directives;
}

/**
 * Directives with a source removed.
 *
 * @param array<string, string> $directives Directive => sources.
 * @param string                $directive  Directive.
 * @param string                $source     Source.
 * @return array<string, string>
 */
function shawesome_sh_csp_remove_source( $directives, $directive, $source ) {
	$sources = preg_split( '/ +/', $directives[ $directive ], -1, PREG_SPLIT_NO_EMPTY );

	$directives[ $directive ] = implode( ' ', array_diff( false === $sources ? array() : $sources, array( $source ) ) );

	return $directives;
}

/**
 * Whether a source is valid in a directive: a keyword, a hash, a scheme or a
 * host source. Separators, quotes in the wrong place, whitespace and control
 * characters are never valid, so a source can never break out of its
 * directive or header. Nor is "$": Apache expands ${NAME} in the .htaccess
 * and Nginx expands $name in header values, and neither can escape it.
 *
 * @param string $directive Directive name.
 * @param string $source    Source.
 * @return bool
 */
function shawesome_sh_csp_valid_source( $directive, $source ) {
	$frame    = 'frame-ancestors' === $directive;
	$keywords = $frame
		? array( "'self'", "'none'" )
		: array( "'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "'unsafe-hashes'", "'wasm-unsafe-eval'", "'report-sample'" );

	if ( '' !== shawesome_sh_csp_source_mistake( $source ) ) {
		return false;
	}

	return in_array( strtolower( $source ), $keywords, true )
		|| ( ! $frame && 1 === preg_match( '~^\'(?:sha256|sha384|sha512)-[a-z0-9+/_=-]+\'$~i', $source ) )
		|| 1 === preg_match( '~^[a-z][a-z0-9+.-]*:$~i', $source )
		|| 1 === preg_match( '~^(?:[a-z][a-z0-9+.-]*://)?(?:\*|(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*)(?::(?:[0-9]{1,5}|\*))?(?:/[^\x00-\x20\x7f;,\'"$]*)?$~i', $source );
}

/**
 * Hint for a source that matches the grammar but is almost certainly a typo:
 * a scheme without its colon ("https//…" is a host named "https") or a
 * keyword without quotes ("self" is a host named "self"). Empty otherwise.
 *
 * @param string $source Source.
 * @return string
 */
function shawesome_sh_csp_source_mistake( $source ) {
	if ( preg_match( '~^([a-z][a-z0-9+.-]*)//(.+)$~i', $source, $match ) ) {
		/* translators: %s: corrected source */
		return sprintf( __( 'Missing ":" after the scheme. Did you mean %s?', 'shawesome-security-headers' ), $match[1] . '://' . $match[2] );
	}

	if ( preg_match( '~^(self|none|unsafe-inline|unsafe-eval|strict-dynamic|unsafe-hashes|wasm-unsafe-eval|report-sample)$~i', $source ) ) {
		/* translators: %s: source in single quotes */
		return sprintf( __( 'Keywords need single quotes: %s', 'shawesome-security-headers' ), "'" . strtolower( $source ) . "'" );
	}

	return '';
}

/**
 * Why a source is not valid, with a hint where possible.
 *
 * @param string $source Source.
 * @return string
 */
function shawesome_sh_csp_source_error( $source ) {
	$mistake = shawesome_sh_csp_source_mistake( $source );

	return '' === $mistake ? __( 'Not a valid source.', 'shawesome-security-headers' ) : $mistake;
}

/**
 * Why a valid source is risky, or an empty string.
 *
 * @param string $source Source.
 * @return string
 */
function shawesome_sh_csp_source_risk( $source ) {
	$risks = array(
		"'unsafe-inline'" => __( 'Injected inline code can run too.', 'shawesome-security-headers' ),
		"'unsafe-eval'"   => __( 'Strings can run as code; this removes most protection against cross-site scripting.', 'shawesome-security-headers' ),
		'*'               => __( 'Allows any host.', 'shawesome-security-headers' ),
	);

	return isset( $risks[ strtolower( $source ) ] ) ? $risks[ strtolower( $source ) ] : '';
}

/**
 * Normalize the sources of a directive, or null if one of them is invalid or
 * 'none' does not stand alone.
 *
 * @param string $directive Directive name.
 * @param string $value     Sources separated by whitespace.
 * @return string|null
 */
function shawesome_sh_csp_sanitize_sources( $directive, $value ) {
	if ( strlen( $value ) > 2000 ) {
		return null;
	}

	$sources = preg_split( '/[ \t]+/', trim( $value ), -1, PREG_SPLIT_NO_EMPTY );
	$sources = false === $sources ? array() : $sources;

	foreach ( $sources as $source ) {
		if ( ! shawesome_sh_csp_valid_source( $directive, $source ) ) {
			return null;
		}
	}

	if ( count( $sources ) > 1 && in_array( "'none'", array_map( 'strtolower', $sources ), true ) ) {
		return null;
	}

	return implode( ' ', $sources );
}

/**
 * Policy of the current site, with the default for each missing or invalid
 * value:
 *
 * - mode and directives: the sources of the site itself.
 * - upgrade: whether it adds upgrade-insecure-requests (a directive without
 *   sources, so it is a switch and not part of the directives).
 * - inherit: whether the site inherits the policy of the main site, in a
 *   subdirectory network (see shawesome_sh_csp_inherited()). Its directives
 *   then add sources to the inherited ones and have no defaults of their own.
 * - removed: inherited sources the site leaves out, by directive.
 * - hidden: suggestions of the network the site hid, by directive.
 *
 * Inheriting has no admin screen yet; the format is fixed now, so stored
 * policies need no migration when it gets one. Policies stored before state
 * inherit as false (see shawesome_sh_upgrade_site()).
 *
 * @return array{mode: string, directives: array<string, string>, upgrade: bool, inherit: bool, removed: array<string, string>, hidden: array<string, string>}
 */
function shawesome_sh_get_csp() {
	$saved      = (array) get_option( SHAWESOME_SH_CSP_OPTION, array() );
	$directives = isset( $saved['directives'] ) ? (array) $saved['directives'] : array();
	$lists      = array(
		'removed' => isset( $saved['removed'] ) ? (array) $saved['removed'] : array(),
		'hidden'  => isset( $saved['hidden'] ) ? (array) $saved['hidden'] : array(),
	);
	$csp        = array(
		'mode'       => isset( $saved['mode'] ) && in_array( $saved['mode'], shawesome_sh_csp_modes(), true ) ? $saved['mode'] : '',
		'directives' => array(),
		'upgrade'    => ! empty( $saved['upgrade'] ),
		'inherit'    => ! empty( $saved['inherit'] ),
		'removed'    => array(),
		'hidden'     => array(),
	);

	foreach ( shawesome_sh_csp_directives() as $directive => $default ) {
		$value                           = isset( $directives[ $directive ] ) && is_string( $directives[ $directive ] ) ? shawesome_sh_csp_sanitize_sources( $directive, $directives[ $directive ] ) : null;
		$csp['directives'][ $directive ] = null === $value ? ( $csp['inherit'] ? '' : $default ) : $value;

		foreach ( $lists as $list => $values ) {
			$value = isset( $values[ $directive ] ) && is_string( $values[ $directive ] ) ? shawesome_sh_csp_sanitize_sources( $directive, $values[ $directive ] ) : null;
			if ( null !== $value && '' !== $value ) {
				$csp[ $list ][ $directive ] = $value;
			}
		}
	}

	return $csp;
}

/**
 * Whether a source can be suggested by the network: a valid host or scheme
 * source, no keyword, hash or *. Those need a decision per site.
 *
 * @param string $directive Directive.
 * @param string $source    Source.
 * @return bool
 */
function shawesome_sh_csp_valid_suggestion( $directive, $source ) {
	return "'" !== substr( $source, 0, 1 ) && '*' !== $source && shawesome_sh_csp_valid_source( $directive, $source );
}

/**
 * Why a source cannot be suggested by the network.
 *
 * @param string $source Source.
 * @return string
 */
function shawesome_sh_csp_suggestion_error( $source ) {
	return "'" === substr( $source, 0, 1 ) || '*' === $source
		? __( 'Only hosts and schemes can be suggested; keywords and * need a decision on each site.', 'shawesome-security-headers' )
		: shawesome_sh_csp_source_error( $source );
}

/**
 * Sources the network suggests to its sites, by directive of the site
 * policy. Empty on a single site and when the plugin is not active for the
 * whole network.
 *
 * @return array<string, string> Directive => sources.
 */
function shawesome_sh_get_csp_suggestions() {
	$saved       = shawesome_sh_network_active() ? (array) get_site_option( SHAWESOME_SH_CSP_SUGGESTIONS_OPTION, array() ) : array();
	$suggestions = array();

	foreach ( array_keys( shawesome_sh_csp_directives() ) as $directive ) {
		$sources = isset( $saved[ $directive ] ) && is_string( $saved[ $directive ] ) ? (array) preg_split( '/ +/', $saved[ $directive ], -1, PREG_SPLIT_NO_EMPTY ) : array();
		$sources = array_filter(
			$sources,
			function ( $source ) use ( $directive ) {
				return shawesome_sh_csp_valid_suggestion( $directive, $source );
			}
		);

		if ( $sources ) {
			$suggestions[ $directive ] = implode( ' ', $sources );
		}
	}

	return $suggestions;
}

/**
 * Suggestions of the network a site sees, by directive: not those its policy
 * already allows, and not those it hid. Also the number of hidden ones.
 *
 * @param array<string, mixed> $csp Result of shawesome_sh_get_csp().
 * @return array{shown: array<string, string[]>, hidden: array<string, int>}
 */
function shawesome_sh_csp_site_suggestions( $csp ) {
	$result = array(
		'shown'  => array(),
		'hidden' => array(),
	);

	foreach ( shawesome_sh_get_csp_suggestions() as $directive => $sources ) {
		$hidden = isset( $csp['hidden'][ $directive ] ) ? explode( ' ', $csp['hidden'][ $directive ] ) : array();

		foreach ( explode( ' ', $sources ) as $source ) {
			if ( in_array( $source, $hidden, true ) ) {
				$result['hidden'][ $directive ] = ( isset( $result['hidden'][ $directive ] ) ? $result['hidden'][ $directive ] : 0 ) + 1;
			} elseif ( ! shawesome_sh_csp_allows( $csp['directives'], $directive, $source ) ) {
				$result['shown'][ $directive ][] = $source;
			}
		}
	}

	return $result;
}

/**
 * Directives of the main site the current site inherits, or null: only for a
 * site that shares the host of a subdirectory network, is not the main site
 * and inherits.
 *
 * @param array{inherit: bool} $csp Result of shawesome_sh_get_csp().
 * @return array<string, string>|null
 */
function shawesome_sh_csp_inherited( $csp ) {
	if ( ! $csp['inherit'] || is_main_site() || ! shawesome_sh_shares_network_host() ) {
		return null;
	}

	switch_to_blog( get_main_site_id() );
	$directives = shawesome_sh_get_csp()['directives'];
	restore_current_blog();

	return $directives;
}

/**
 * Directives a site sends: the inherited sources without the removed ones,
 * plus the sources of the site.
 *
 * @param array<string, string>      $own       Directives of the site.
 * @param array<string, string>|null $inherited Directives of the main site, null when the site does not inherit.
 * @param array<string, string>      $removed   Inherited sources the site leaves out, by directive.
 * @return array<string, string>
 */
function shawesome_sh_csp_merge( $own, $inherited, $removed ) {
	if ( null === $inherited ) {
		return $own;
	}

	$split = function ( $sources ) {
		return (array) preg_split( '/ +/', $sources, -1, PREG_SPLIT_NO_EMPTY );
	};

	foreach ( $own as $directive => $value ) {
		$sources = array_diff( $split( isset( $inherited[ $directive ] ) ? $inherited[ $directive ] : '' ), $split( isset( $removed[ $directive ] ) ? $removed[ $directive ] : '' ) );
		$sources = array_values( array_unique( array_merge( $sources, $split( $value ) ) ) );

		if ( count( $sources ) > 1 ) {
			$sources = array_values( array_diff( $sources, array( "'none'" ) ) );
		}

		$own[ $directive ] = implode( ' ', $sources );
	}

	return $own;
}

/**
 * Policy of the current site as it is sent: with the inherited sources.
 *
 * @return array{mode: string, directives: array<string, string>, upgrade: bool, inherit: bool, removed: array<string, string>}
 */
function shawesome_sh_get_csp_sent() {
	$csp               = shawesome_sh_get_csp();
	$csp['directives'] = shawesome_sh_csp_merge( $csp['directives'], shawesome_sh_csp_inherited( $csp ), $csp['removed'] );

	return $csp;
}

/**
 * Policy of the network, with the default for each missing or invalid value.
 * Off on a single site and when the plugin is not active for the whole
 * network.
 *
 * @return array{mode: string, directives: array<string, string>}
 */
function shawesome_sh_get_csp_network() {
	$saved      = shawesome_sh_network_active() ? (array) get_site_option( SHAWESOME_SH_CSP_NETWORK_OPTION, array() ) : array();
	$directives = isset( $saved['directives'] ) ? (array) $saved['directives'] : array();
	$csp        = array(
		'mode'       => isset( $saved['mode'] ) && in_array( $saved['mode'], shawesome_sh_csp_modes(), true ) ? $saved['mode'] : '',
		'directives' => array(),
	);

	foreach ( shawesome_sh_csp_network_directives() as $directive => $definition ) {
		$value                           = isset( $directives[ $directive ] ) ? $directives[ $directive ] : null;
		$csp['directives'][ $directive ] = '' === $value || in_array( $value, $definition['values'], true ) ? $value : $definition['default'];
	}

	return $csp;
}

/**
 * Text of a policy: its directives that have a value. upgrade-insecure-requests
 * has no value.
 *
 * @param array<string, string> $directives Directive => sources.
 * @return string
 */
function shawesome_sh_csp_policy( $directives ) {
	$parts = array();

	foreach ( $directives as $directive => $value ) {
		if ( '' !== $value ) {
			$parts[] = 'upgrade-insecure-requests' === $directive ? $directive : $directive . ' ' . $value;
		}
	}

	return implode( '; ', $parts );
}

/**
 * Headers for the policies of the network and of the site. Policies with the
 * same mode share a header, separated by a comma, which browsers read as
 * separate policies. The embed template gets no frame-ancestors, as it is
 * made to be framed by other sites. upgrade-insecure-requests is only sent
 * with Enforce: browsers ignore it in a report-only policy and log an error.
 *
 * Each policy reports to its own endpoint: report-uri always, and on HTTPS
 * also report-to with Reporting-Endpoints. Browsers only use the Reporting
 * API on secure origins, and Chrome then ignores report-uri, so on HTTP
 * report-to would lose every report. A policy without an address asks for
 * no reports.
 *
 * @param array{mode: string, directives: array<string, string>, upgrade?: bool} $site    Result of shawesome_sh_get_csp().
 * @param array{mode: string, directives: array<string, string>, upgrade?: bool} $network Result of shawesome_sh_get_csp_network().
 * @param bool                                                                   $embed   Whether the response is the embed template.
 * @param array<string, string>                                                  $urls    Report address by policy ("site", "network").
 * @param bool                                                                   $secure  Whether the site uses HTTPS.
 * @return array<string, string> Header name => value.
 */
function shawesome_sh_csp_headers( $site, $network, $embed, $urls, $secure ) {
	$headers   = array();
	$endpoints = array();

	foreach ( array(
		'network' => $network,
		'site'    => $site,
	) as $type => $csp ) {
		$directives = $csp['directives'];
		if ( ! empty( $csp['upgrade'] ) && 'enforce' === $csp['mode'] ) {
			$directives['upgrade-insecure-requests'] = 'on';
		}
		if ( $embed ) {
			unset( $directives['frame-ancestors'] );
		}

		$policy = shawesome_sh_csp_policy( $directives );
		if ( '' === $csp['mode'] || '' === $policy ) {
			continue;
		}

		if ( '' !== $urls[ $type ] ) {
			$policy .= '; report-uri ' . $urls[ $type ];
			if ( $secure ) {
				$policy     .= '; report-to shawesome-csp-' . $type;
				$endpoints[] = 'shawesome-csp-' . $type . '="' . $urls[ $type ] . '"';
			}
		}

		$name             = 'enforce' === $csp['mode'] ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only';
		$headers[ $name ] = isset( $headers[ $name ] ) ? $headers[ $name ] . ', ' . $policy : $policy;
	}

	if ( $endpoints ) {
		$headers['Reporting-Endpoints'] = implode( ', ', $endpoints );
	}

	return $headers;
}

/**
 * Names of the headers of the policies.
 *
 * @return string[]
 */
function shawesome_sh_csp_header_names() {
	return array( 'Content-Security-Policy', 'Content-Security-Policy-Report-Only', 'Reporting-Endpoints' );
}

/**
 * Headers of both policies of the current site as they are now, for the
 * server configuration (see shawesome_sh_snippets()).
 *
 * @param bool $embed Whether for the embed template.
 * @return array<string, string> Header name => value.
 */
function shawesome_sh_csp_server_headers( $embed ) {
	return shawesome_sh_csp_headers( shawesome_sh_get_csp_sent(), shawesome_sh_get_csp_network(), $embed, shawesome_sh_report_urls(), shawesome_sh_uses_https() );
}

/**
 * Headers of each policy of the current site as it is now, on its own and
 * without the embed template; empty for a policy that is off.
 *
 * @return array<string, array<string, string>> Policy ("site", "network") => header name => value, without Reporting-Endpoints.
 */
function shawesome_sh_csp_policy_headers() {
	$off    = array(
		'mode'       => '',
		'directives' => array(),
	);
	$result = array(
		'site'    => shawesome_sh_csp_headers( shawesome_sh_get_csp_sent(), $off, false, shawesome_sh_report_urls(), shawesome_sh_uses_https() ),
		'network' => shawesome_sh_csp_headers( $off, shawesome_sh_get_csp_network(), false, shawesome_sh_report_urls(), shawesome_sh_uses_https() ),
	);

	foreach ( $result as $type => $headers ) {
		unset( $result[ $type ]['Reporting-Endpoints'] );
	}

	return $result;
}

/**
 * Report addresses of both policies of the current site; '' for the site
 * policy when its reports are turned off.
 *
 * @return array<string, string> Policy => address.
 */
function shawesome_sh_report_urls() {
	return array(
		'site'    => shawesome_sh_get_preferences()['reports'] ? shawesome_sh_report_url( 'site' ) : '',
		'network' => shawesome_sh_report_url( 'network' ),
	);
}

/**
 * Whether the current site uses HTTPS, by its home address.
 *
 * @return bool
 */
function shawesome_sh_uses_https() {
	return 'https' === wp_parse_url( home_url(), PHP_URL_SCHEME );
}

/**
 * Add the policies to the headers of a frontend response. Policies of other
 * plugins with the same header name are kept; a probe gets none. A policy the
 * last check found in the response without the plugin's headers is sent by
 * the server configuration (the block in the .htaccess or a copied snippet),
 * so it is not sent a second time.
 *
 * @param string[] $headers Headers of the response.
 * @return string[]
 */
function shawesome_sh_csp_filter_headers( $headers ) {
	if ( shawesome_sh_is_probe() ) {
		return $headers;
	}

	$probe  = shawesome_sh_get_probe();
	$served = isset( $probe['pages']['headers'] ) ? shawesome_sh_csp_found( $probe['pages']['headers'] ) : array();
	$off    = array(
		'mode'       => '',
		'directives' => array(),
	);
	$site   = empty( $served['site'] ) ? shawesome_sh_get_csp_sent() : $off;
	$net    = empty( $served['network'] ) ? shawesome_sh_get_csp_network() : $off;

	foreach ( shawesome_sh_csp_headers( $site, $net, is_embed(), shawesome_sh_report_urls(), shawesome_sh_uses_https() ) as $name => $value ) {
		$headers[ $name ] = isset( $headers[ $name ] ) ? $headers[ $name ] . ', ' . $value : $value;
	}

	return $headers;
}
add_filter( 'wp_headers', 'shawesome_sh_csp_filter_headers' );

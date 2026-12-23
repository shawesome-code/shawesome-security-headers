<?php
/**
 * Admin pages for the Content Security Policy and its reports: the policy of
 * a site with suggestions from its reports, the policy of the network, the
 * list of reports, and the notice about new reports.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/class-shawesome-sh-reports-table.php';

/**
 * Texts of the modes of a policy, by mode.
 *
 * @param bool $network Texts for the network policy.
 * @return array<string, array{label: string, desc: string}>
 */
function shawesome_sh_csp_mode_texts( $network = false ) {
	return array(
		''            => array(
			'label' => __( 'Off', 'shawesome-security-headers' ),
			'desc'  => $network ? __( 'No network policy is sent.', 'shawesome-security-headers' ) : __( 'No policy is sent. No reports are collected.', 'shawesome-security-headers' ),
		),
		'report-only' => array(
			'label' => __( 'Report only', 'shawesome-security-headers' ),
			'desc'  => $network ? __( 'Browsers report violations from all sites, but block nothing.', 'shawesome-security-headers' ) : __( 'Browsers report what the policy would block, but block nothing. Stay here until the reports are quiet.', 'shawesome-security-headers' ),
		),
		'enforce'     => array(
			'label' => __( 'Enforce', 'shawesome-security-headers' ),
			'desc'  => $network ? __( 'Browsers enforce the hardening directives on every site.', 'shawesome-security-headers' ) : __( 'Browsers block everything the policy does not allow.', 'shawesome-security-headers' ),
		),
	);
}

/**
 * Short texts of the directives, by directive.
 *
 * @return array<string, string>
 */
function shawesome_sh_csp_directive_texts() {
	return array(
		'default-src'               => __( 'Fallback for every type not listed', 'shawesome-security-headers' ),
		'script-src'                => __( 'JavaScript', 'shawesome-security-headers' ),
		'style-src'                 => __( 'Stylesheets', 'shawesome-security-headers' ),
		'img-src'                   => __( 'Images', 'shawesome-security-headers' ),
		'font-src'                  => __( 'Web fonts', 'shawesome-security-headers' ),
		'connect-src'               => __( 'fetch, XHR, WebSocket', 'shawesome-security-headers' ),
		'media-src'                 => __( 'Audio and video', 'shawesome-security-headers' ),
		'frame-src'                 => __( 'Embedded frames: videos, payment forms', 'shawesome-security-headers' ),
		'worker-src'                => __( 'Web workers and service workers', 'shawesome-security-headers' ),
		'manifest-src'              => __( 'Web app manifests', 'shawesome-security-headers' ),
		'object-src'                => __( 'Plugins in <object> and <embed>', 'shawesome-security-headers' ),
		'base-uri'                  => __( 'Addresses for the <base> element', 'shawesome-security-headers' ),
		'form-action'               => __( 'Where forms may be sent', 'shawesome-security-headers' ),
		// The preview of the Customizer replaces the policy with frame-ancestors 'self', so only page builders are affected.
		'frame-ancestors'           => __( "Who may show this site in a frame. 'none' also blocks page builders such as Elementor.", 'shawesome-security-headers' ),
		'upgrade-insecure-requests' => __( 'Loads http:// resources over HTTPS automatically. Only in Enforce; browsers ignore it in Report only.', 'shawesome-security-headers' ),
	);
}

/**
 * Render the mode of a policy as a card with radio buttons.
 *
 * @param string $mode    Current mode.
 * @param bool   $network Texts for the network policy.
 */
function shawesome_sh_render_csp_mode( $mode, $network = false ) {
	?>
	<div class="shawesome-sh-box">
		<h2><?php esc_html_e( 'Mode', 'shawesome-security-headers' ); ?></h2>
		<fieldset class="shawesome-sh-modes">
			<legend class="screen-reader-text"><?php esc_html_e( 'Mode', 'shawesome-security-headers' ); ?></legend>
			<?php foreach ( shawesome_sh_csp_mode_texts( $network ) as $value => $text ) : ?>
				<label class="shawesome-sh-mode">
					<span class="shawesome-sh-mode__title">
						<input type="radio" name="mode" value="<?php echo esc_attr( $value ); ?>" <?php checked( $mode, $value ); ?>>
						<?php echo esc_html( $text['label'] ); ?>
						<?php if ( '' === $value ) : ?>
							<span class="shawesome-sh-tag"><?php esc_html_e( 'default', 'shawesome-security-headers' ); ?></span>
						<?php endif; ?>
					</span>
					<span class="shawesome-sh-mode__desc"><?php echo esc_html( $text['desc'] ); ?></span>
				</label>
			<?php endforeach; ?>
		</fieldset>
	</div>
	<?php
}

/**
 * Blocks of the output box: one per header, with one directive per line, so
 * long policies wrap instead of scrolling.
 *
 * @param array<string, string> $headers Header name => value.
 * @return array<int, array{name: string, text: string, class: string}>
 */
function shawesome_sh_csp_blocks( $headers ) {
	$classes = array(
		'Content-Security-Policy'             => 'is-enforce',
		'Content-Security-Policy-Report-Only' => 'is-report',
	);
	$blocks  = array();

	foreach ( $headers as $name => $value ) {
		$blocks[] = array(
			'name'  => $name,
			'text'  => (string) preg_replace( '/([;,]) */', "$1\n", $value ),
			'class' => isset( $classes[ $name ] ) ? $classes[ $name ] : '',
		);
	}

	return $blocks;
}

/**
 * Render headers as blocks of the output box.
 *
 * @param array<string, string> $headers Header name => value.
 * @param string                $none    Text without headers.
 */
function shawesome_sh_render_csp_blocks( $headers, $none ) {
	if ( ! $headers ) {
		printf( '<p class="shawesome-sh-output__empty">%s</p>', esc_html( $none ) );
		return;
	}

	foreach ( shawesome_sh_csp_blocks( $headers ) as $block ) {
		printf(
			'<div class="shawesome-sh-block %s"><div class="shawesome-sh-block__label">%s</div><pre>%s</pre></div>',
			esc_attr( $block['class'] ),
			esc_html( $block['name'] ),
			esc_html( $block['text'] )
		);
	}
}

/**
 * Render the headers a policy results in, as an output box.
 *
 * @param string                $title   Heading.
 * @param array<string, string> $headers Header name => value.
 */
function shawesome_sh_render_csp_preview( $title, $headers ) {
	?>
	<section class="shawesome-sh-box">
		<h2><?php echo esc_html( $title ); ?></h2>
		<div class="shawesome-sh-output"><?php shawesome_sh_render_csp_blocks( $headers, __( 'No policy is sent.', 'shawesome-security-headers' ) ); ?></div>
	</section>
	<?php
}

/**
 * Render a warning for each policy of the plugin the last check did not find
 * on the pages as visitors get them, usually because of a page cache.
 */
function shawesome_sh_render_csp_arrival() {
	$probe  = shawesome_sh_get_probe();
	$labels = array(
		'site'    => __( 'Does not arrive: visitors get the pages without the policy of this site, or with an older version of it.', 'shawesome-security-headers' ),
		'network' => __( 'Does not arrive: visitors get the pages without the policy of the network, or with an older version of it.', 'shawesome-security-headers' ),
	);

	foreach ( isset( $probe['csp'] ) ? array_keys( (array) $probe['csp'], false, true ) : array() as $type ) {
		if ( isset( $labels[ $type ] ) ) {
			printf(
				'<div class="notice notice-error inline"><p>%s %s <a href="%s">%s</a></p></div>',
				esc_html( $labels[ $type ] ),
				esc_html__( 'Usually a page cache causes this: clear it after each change of the policy, or let the server send the policy.', 'shawesome-security-headers' ),
				esc_url( shawesome_sh_page_url() ),
				esc_html__( 'Server configuration on the Overview tab', 'shawesome-security-headers' )
			);
		}
	}
}

/**
 * Policies set externally, from the headers of the check without the plugin's
 * headers: the policies of the plugin that the server configuration sends
 * (the block in the .htaccess or a copied snippet) are left out.
 *
 * @param array<string, string[]> $headers Headers of the pages target.
 * @return array<string, string> Header name => policies set externally.
 */
function shawesome_sh_csp_external( $headers ) {
	$own      = shawesome_sh_csp_policy_headers();
	$external = array();

	foreach ( array( 'Content-Security-Policy', 'Content-Security-Policy-Report-Only' ) as $name ) {
		$value = isset( $headers[ $name ] ) ? implode( ', ', $headers[ $name ] ) : '';

		foreach ( $own as $policies ) {
			if ( isset( $policies[ $name ] ) ) {
				$value = str_replace( $policies[ $name ], '', $value );
			}
		}

		$value = trim( (string) preg_replace( '/(?:,\s*){2,}/', ', ', $value ), ", \t" );
		if ( '' !== $value ) {
			$external[ $name ] = $value;
		}
	}

	return $external;
}

/**
 * Headers the site policy results in, without the network policy.
 *
 * @param array{mode: string, directives: array<string, string>} $csp Policy of the site.
 * @return array<string, string> Header name => value.
 */
function shawesome_sh_csp_site_headers( $csp ) {
	return shawesome_sh_csp_headers(
		$csp,
		array(
			'mode'       => '',
			'directives' => array(),
		),
		false,
		shawesome_sh_report_urls(),
		shawesome_sh_uses_https()
	);
}

/**
 * Render the output box of the site policy, with two views: the header after
 * saving the values in the form, and the policies the last check found on
 * the front page. Without JavaScript both are shown, the preview with the
 * saved values.
 *
 * @param array{mode: string, directives: array<string, string>} $csp Policy of the site.
 */
function shawesome_sh_render_csp_output( $csp ) {
	$probe  = shawesome_sh_get_probe();
	$format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
	$found  = array();

	if ( isset( $probe['live']['headers'] ) ) {
		foreach ( shawesome_sh_csp_header_names() as $name ) {
			if ( ! empty( $probe['live']['headers'][ $name ] ) ) {
				$found[ $name ] = implode( ', ', $probe['live']['headers'][ $name ] );
			}
		}
	}

	$labels = array(
		'preview' => __( 'Preview after save', 'shawesome-security-headers' ),
		'checked' => __( 'Last checked', 'shawesome-security-headers' ),
	);
	?>
	<section class="shawesome-sh-box" data-tabs>
		<header class="shawesome-sh-box-head">
			<h2><?php esc_html_e( 'Output', 'shawesome-security-headers' ); ?></h2>
			<div class="shawesome-sh-switch hide-if-no-js" role="group" aria-label="<?php esc_attr_e( 'Output', 'shawesome-security-headers' ); ?>">
				<?php foreach ( $labels as $tab => $label ) : ?>
					<button type="button" data-tab="<?php echo esc_attr( $tab ); ?>" aria-pressed="<?php echo 'preview' === $tab ? 'true' : 'false'; ?>"><?php echo esc_html( $label ); ?></button>
				<?php endforeach; ?>
			</div>
		</header>
		<div data-panel="preview">
			<h3 class="hide-if-js shawesome-sh-output__title"><?php echo esc_html( $labels['preview'] ); ?></h3>
			<p class="screen-reader-text" role="status" data-preview-status data-updated="<?php esc_attr_e( 'Preview updated.', 'shawesome-security-headers' ); ?>" data-invalid="<?php /* translators: %d: number of invalid sources */ esc_attr_e( 'Invalid sources: %d', 'shawesome-security-headers' ); ?>"></p>
			<div class="shawesome-sh-output" data-preview><?php shawesome_sh_render_csp_blocks( shawesome_sh_csp_site_headers( $csp ), __( 'No policy is sent.', 'shawesome-security-headers' ) ); ?></div>
			<ul class="shawesome-sh-output__invalid" data-preview-invalid hidden></ul>
			<p class="shawesome-sh-output__note"><?php esc_html_e( 'The header of this site with the values above. The network policy is sent on top.', 'shawesome-security-headers' ); ?></p>
		</div>
		<div data-panel="checked">
			<h3 class="hide-if-js shawesome-sh-output__title"><?php echo esc_html( $labels['checked'] ); ?></h3>
			<div class="shawesome-sh-output"><?php shawesome_sh_render_csp_blocks( $found, __( 'No policy found.', 'shawesome-security-headers' ) ); ?></div>
			<p class="shawesome-sh-output__note">
				<?php
				echo esc_html(
					empty( $probe['live']['time'] )
						? __( 'Not checked yet.', 'shawesome-security-headers' )
						/* translators: %s: date and time */
						: sprintf( __( 'What visitors got on %s, including the policies of the network and of other sources.', 'shawesome-security-headers' ), wp_date( $format, (int) $probe['live']['time'] ) )
				);
				?>
			</p>
		</div>
	</section>
	<?php
}

/**
 * Directives with the posted chip fields applied, and the posted sources that
 * are not valid. The caller checks capability and nonce.
 *
 * Each shown directive posts its sources as a list ($field[directive][]),
 * plus the text of its "Add source" field (add[directive]); a directive
 * without sources is left out. A remove button posts "directive source"; the
 * "Add directive" row posts new_directive and new_sources.
 *
 * Sources are only stripped of tags, not passed through sanitize_text_field(),
 * which would remove percent-encoded octets such as %20 from paths; the
 * validation of each source is the boundary.
 *
 * @param string                $field      Name of the lists of sources.
 * @param array<string, string> $directives Current directives => sources.
 * @param callable              $valid      Whether a source is valid: fn( string $directive, string $source ): bool.
 * @param callable              $error      Why a source is not valid: fn( string $source ): string.
 * @return array{0: array<string, string>, 1: array<string, array<string, string>>} Directives, and invalid sources by directive => source => reason.
 */
function shawesome_sh_csp_parse_post( $field, $directives, $valid, $error ) {
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- checked by the callers.
	$shown   = isset( $_POST['shown'] ) ? array_map( 'sanitize_key', (array) wp_unslash( $_POST['shown'] ) ) : array();
	$remove  = isset( $_POST['remove'] ) ? explode( ' ', wp_strip_all_tags( wp_unslash( $_POST['remove'] ) ), 2 ) : array();
	$new     = isset( $_POST['new_directive'] ) ? sanitize_key( wp_unslash( $_POST['new_directive'] ) ) : '';
	$invalid = array();

	foreach ( array_keys( $directives ) as $directive ) {
		$posted = array();

		if ( in_array( $directive, $shown, true ) ) {
			$posted = isset( $_POST[ $field ][ $directive ] ) ? array_map( 'wp_strip_all_tags', (array) wp_unslash( $_POST[ $field ][ $directive ] ) ) : array();
			$added  = isset( $_POST['add'][ $directive ] ) ? wp_strip_all_tags( wp_unslash( $_POST['add'][ $directive ] ) ) : '';
		} elseif ( $new === $directive ) {
			$added = isset( $_POST['new_sources'] ) ? wp_strip_all_tags( wp_unslash( $_POST['new_sources'] ) ) : '';
		} else {
			continue;
		}

		$sources = array();
		foreach ( array_merge( $posted, preg_split( '/\s+/', $added, -1, PREG_SPLIT_NO_EMPTY ) ) as $source ) {
			if ( array( $directive, $source ) === $remove || in_array( $source, $sources, true ) ) {
				continue;
			}

			if ( $valid( $directive, $source ) ) {
				$sources[] = $source;
			} else {
				$invalid[ $directive ][ $source ] = $error( $source );
			}
		}

		// Keywords are case-insensitive (see shawesome_sh_csp_sanitize_sources()).
		$none = preg_grep( "/^'none'$/i", $sources );

		if ( count( $sources ) > 1 && $none ) {
			$sources = array_values( array_diff( $sources, $none ) );

			$invalid[ $directive ][ reset( $none ) ] = __( "'none' only stands alone, so it was removed.", 'shawesome-security-headers' );
		}

		$directives[ $directive ] = implode( ' ', $sources );
	}
	// phpcs:enable

	return array( $directives, $invalid );
}

/**
 * Pairs of directive and source posted by buttons of network suggestions,
 * limited to the current suggestions of the network.
 *
 * @param string $name Name of the field: accept_network or hide_suggestion.
 * @return array<int, array{0: string, 1: string}>
 */
function shawesome_sh_csp_posted_suggestions( $name ) {
	$suggestions = shawesome_sh_get_csp_suggestions();
	$pairs       = array();

	// phpcs:ignore WordPress.Security.NonceVerification.Missing -- checked by the callers.
	$values = isset( $_POST[ $name ] ) ? array_map( 'wp_strip_all_tags', (array) wp_unslash( $_POST[ $name ] ) ) : array();

	foreach ( $values as $value ) {
		$pair = explode( ' ', $value, 2 );

		if ( 2 === count( $pair ) && isset( $suggestions[ $pair[0] ] ) && in_array( $pair[1], explode( ' ', $suggestions[ $pair[0] ] ), true ) ) {
			$pairs[] = $pair;
		}
	}

	return $pairs;
}

/**
 * The policy of the site with the posted form applied, and the posted sources
 * that are not valid. The caller checks capability and nonce.
 *
 * Applied suggestions from reports post the IDs of their reports, applied
 * suggestions of the network post "directive source"; both sources are added
 * the same way as by hand. Hidden network suggestions post "directive source"
 * as well; a directive's button "Show hidden suggestions" posts its name.
 *
 * @return array{csp: array<string, mixed>, invalid: array<string, array<string, string>>, accepted: int[]} Invalid: directive => source => reason; accepted: IDs of the applied reports.
 */
function shawesome_sh_csp_from_post() {
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- checked by the callers.
	$csp     = shawesome_sh_get_csp();
	$mode    = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : null;
	$accept  = isset( $_POST['accept'] ) ? array_map( 'absint', (array) wp_unslash( $_POST['accept'] ) ) : array();
	$unhide  = isset( $_POST['unhide'] ) ? sanitize_key( wp_unslash( $_POST['unhide'] ) ) : '';
	$applied = array();

	if ( in_array( $mode, shawesome_sh_csp_modes(), true ) ) {
		$csp['mode'] = $mode;
	}
	$csp['upgrade'] = ! empty( $_POST['upgrade'] );
	// phpcs:enable

	list( $csp['directives'], $invalid ) = shawesome_sh_csp_parse_post( 'directives', $csp['directives'], 'shawesome_sh_csp_valid_source', 'shawesome_sh_csp_source_error' );

	foreach ( array_unique( $accept ) as $id ) {
		$report     = shawesome_sh_get_report( $id );
		$suggestion = $report ? shawesome_sh_csp_suggestion( $report->policy, $report->directive, $report->blocked ) : null;

		if ( $suggestion ) {
			$csp['directives'] = shawesome_sh_csp_add_source( $csp['directives'], $suggestion['directive'], $suggestion['source'] );
			$applied[]         = $id;
		}
	}

	foreach ( shawesome_sh_csp_posted_suggestions( 'accept_network' ) as $pair ) {
		$csp['directives'] = shawesome_sh_csp_add_source( $csp['directives'], $pair[0], $pair[1] );
	}

	foreach ( shawesome_sh_csp_posted_suggestions( 'hide_suggestion' ) as $pair ) {
		$csp['hidden'][ $pair[0] ] = trim( ( isset( $csp['hidden'][ $pair[0] ] ) ? $csp['hidden'][ $pair[0] ] : '' ) . ' ' . $pair[1] );
	}

	unset( $csp['hidden'][ $unhide ] );

	return array(
		'csp'      => $csp,
		'invalid'  => $invalid,
		'accepted' => $applied,
	);
}

/**
 * Save the policy of the site (posted to admin-post.php?action=shawesome_sh_save_csp).
 * Invalid sources are not saved; they are shown once more with the reason.
 * Applied suggestions are marked as accepted.
 */
function shawesome_sh_save_csp() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save_csp' );

	$result = shawesome_sh_csp_from_post();

	update_option( SHAWESOME_SH_CSP_OPTION, $result['csp'] );
	foreach ( $result['accepted'] as $id ) {
		shawesome_sh_set_report_status( $id, 'accepted' );
	}
	set_transient( 'shawesome_sh_csp_invalid_' . get_current_user_id(), $result['invalid'], MINUTE_IN_SECONDS );

	shawesome_sh_sync_and_check();

	wp_safe_redirect(
		shawesome_sh_page_url(
			array(
				'tab'     => 'csp',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save_csp', 'shawesome_sh_save_csp' );

/**
 * Preview of the header for the posted form, without saving it
 * (admin-ajax.php?action=shawesome_sh_csp_preview, with the nonce of the form).
 */
function shawesome_sh_csp_preview() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( null, 403 );
	}
	check_ajax_referer( 'shawesome_sh_save_csp' );

	$result  = shawesome_sh_csp_from_post();
	$invalid = array();
	foreach ( $result['invalid'] as $directive => $sources ) {
		foreach ( $sources as $source => $reason ) {
			$invalid[] = $directive . ' ' . $source . ' — ' . $reason;
		}
	}

	wp_send_json_success(
		array(
			'blocks'  => shawesome_sh_csp_blocks( shawesome_sh_csp_site_headers( $result['csp'] ) ),
			'empty'   => __( 'No policy is sent.', 'shawesome-security-headers' ),
			'invalid' => $invalid,
		)
	);
}
add_action( 'wp_ajax_shawesome_sh_csp_preview', 'shawesome_sh_csp_preview' );

/**
 * Render a source as a chip with a remove button. Risky sources are marked;
 * invalid ones are shown without a field, so they are not saved again.
 *
 * @param string $directive Directive.
 * @param string $source    Source.
 * @param string $error     Reason why the source is invalid, '' if valid.
 * @param string $field     Name of the list of sources in the form.
 */
function shawesome_sh_render_chip( $directive, $source, $error = '', $field = 'directives' ) {
	$risk  = '' === $error ? shawesome_sh_csp_source_risk( $source ) : '';
	$class = '' !== $error ? ' is-invalid' : ( '' !== $risk ? ' is-risky' : '' );
	?>
	<span class="shawesome-sh-chip<?php echo esc_attr( $class ); ?>">
		<?php if ( '' !== $error ) : ?>
			<span aria-hidden="true">&times;</span>
		<?php elseif ( '' !== $risk ) : ?>
			<span aria-hidden="true">!</span>
		<?php endif; ?>
		<code><?php echo esc_html( $source ); ?></code>
		<?php if ( '' === $error ) : ?>
			<input type="hidden" name="<?php echo esc_attr( $field . '[' . $directive . '][]' ); ?>" value="<?php echo esc_attr( $source ); ?>">
		<?php endif; ?>
		<button type="submit" name="remove" value="<?php echo esc_attr( $directive . ' ' . $source ); ?>" class="shawesome-sh-chip-remove">
			<span aria-hidden="true">&times;</span>
			<span class="screen-reader-text">
				<?php
				/* translators: %s: source */
				echo esc_html( sprintf( __( 'Remove %s', 'shawesome-security-headers' ), $source ) );
				?>
			</span>
		</button>
	</span>
	<?php
}

/**
 * Render the row of a directive: its sources as chips, the reasons for risky
 * and invalid sources, the suggestions of the network, and the field to add a
 * source.
 *
 * Each suggestion is a button: a click adds the source with the next save
 * (admin.js), without JavaScript it saves the form at once. The note below
 * the suggestions describes them, so nothing depends on hovering.
 *
 * @param string                $directive Directive.
 * @param string                $value     Saved sources.
 * @param array<string, string> $invalid   Invalid sources => reason.
 * @param string                $field     Name of the list of sources in the form.
 * @param string[]              $suggested Suggestions of the network for the directive.
 * @param int                   $hidden    Number of suggestions the site hid.
 */
function shawesome_sh_render_directive( $directive, $value, $invalid, $field = 'directives', $suggested = array(), $hidden = 0 ) {
	$sources = preg_split( '/ +/', $value, -1, PREG_SPLIT_NO_EMPTY );
	$sources = false === $sources ? array() : $sources;
	$id      = 'shawesome-sh-add-' . $directive;
	?>
	<div class="shawesome-sh-directive" data-directive="<?php echo esc_attr( $directive ); ?>" data-field="<?php echo esc_attr( $field ); ?>">
		<div class="shawesome-sh-directive-about">
			<code><?php echo esc_html( $directive ); ?></code>
			<span><?php echo esc_html( shawesome_sh_csp_directive_texts()[ $directive ] ); ?></span>
		</div>
		<div class="shawesome-sh-directive-sources">
			<input type="hidden" name="shown[]" value="<?php echo esc_attr( $directive ); ?>">
			<?php /* translators: %s: source */ ?>
			<div class="shawesome-sh-chips" data-remove-label="<?php echo esc_attr( __( 'Remove %s', 'shawesome-security-headers' ) ); ?>">
				<?php
				foreach ( $sources as $source ) {
					shawesome_sh_render_chip( $directive, $source, '', $field );
				}
				foreach ( $invalid as $source => $error ) {
					if ( "'none'" !== $source ) {
						shawesome_sh_render_chip( $directive, $source, $error, $field );
					}
				}
				?>
			</div>
			<?php if ( $suggested || $hidden ) : ?>
				<div class="shawesome-sh-suggested">
					<?php foreach ( $suggested as $source ) : ?>
						<span class="shawesome-sh-suggested__item">
							<?php
							/* translators: %s: source */
							$add = sprintf( __( 'Add %s, suggested by the network', 'shawesome-security-headers' ), $source );
							/* translators: %s: source */
							$undo = sprintf( __( 'Do not add %s', 'shawesome-security-headers' ), $source );
							?>
							<button type="submit" name="accept_network[]" value="<?php echo esc_attr( $directive . ' ' . $source ); ?>" class="shawesome-sh-chip is-suggested" aria-label="<?php echo esc_attr( $add ); ?>" aria-describedby="<?php echo esc_attr( 'shawesome-sh-suggested-' . $directive ); ?>" data-suggest data-source="<?php echo esc_attr( $source ); ?>" data-add-label="<?php echo esc_attr( $add ); ?>" data-undo-label="<?php echo esc_attr( $undo ); ?>">
								<span aria-hidden="true" data-suggest-icon>+</span>
								<code><?php echo esc_html( $source ); ?></code>
								<span class="shawesome-sh-chip__state" data-suggest-state data-added="<?php esc_attr_e( 'added', 'shawesome-security-headers' ); ?>"><?php esc_html_e( 'suggested', 'shawesome-security-headers' ); ?></span>
							</button>
							<button type="submit" name="hide_suggestion[]" value="<?php echo esc_attr( $directive . ' ' . $source ); ?>" class="button-link shawesome-sh-suggested__hide" data-hide data-source="<?php echo esc_attr( $source ); ?>">
								<span data-hide-text data-show="<?php esc_attr_e( 'Show again', 'shawesome-security-headers' ); ?>"><?php esc_html_e( 'Hide', 'shawesome-security-headers' ); ?></span>
								<span class="screen-reader-text">
									<?php
									/* translators: %s: source */
									echo esc_html( sprintf( __( 'suggestion %s', 'shawesome-security-headers' ), $source ) );
									?>
								</span>
							</button>
						</span>
					<?php endforeach; ?>
					<p class="shawesome-sh-chip-note" id="<?php echo esc_attr( 'shawesome-sh-suggested-' . $directive ); ?>">
						<?php
						if ( $suggested ) {
							esc_html_e( 'Suggested by the network. Added with the next save.', 'shawesome-security-headers' );
						}
						if ( $hidden ) {
							?>
							<button type="submit" name="unhide" value="<?php echo esc_attr( $directive ); ?>" class="button-link">
								<?php
								/* translators: %d: number of hidden suggestions */
								echo esc_html( sprintf( _n( 'Show %d hidden suggestion', 'Show %d hidden suggestions', $hidden, 'shawesome-security-headers' ), $hidden ) );
								?>
							</button>
							<?php
						}
						?>
					</p>
				</div>
			<?php endif; ?>
			<?php foreach ( $sources as $source ) : ?>
				<?php if ( '' !== shawesome_sh_csp_source_risk( $source ) ) : ?>
					<p class="shawesome-sh-chip-note is-risky">! <code><?php echo esc_html( $source ); ?></code> &mdash; <?php echo esc_html( shawesome_sh_csp_source_risk( $source ) ); ?></p>
				<?php endif; ?>
			<?php endforeach; ?>
			<?php foreach ( $invalid as $source => $error ) : ?>
				<p class="shawesome-sh-chip-note is-invalid">&times; <code><?php echo esc_html( $source ); ?></code> &mdash; <?php echo esc_html( $error ); ?></p>
			<?php endforeach; ?>
			<div class="shawesome-sh-add">
				<label for="<?php echo esc_attr( $id ); ?>" class="screen-reader-text">
					<?php
					/* translators: %s: directive */
					echo esc_html( sprintf( __( 'Add source to %s', 'shawesome-security-headers' ), $directive ) );
					?>
				</label>
				<input type="text" id="<?php echo esc_attr( $id ); ?>" name="add[<?php echo esc_attr( $directive ); ?>]" class="regular-text code" placeholder="<?php esc_attr_e( 'Add source…', 'shawesome-security-headers' ); ?>" autocomplete="off">
				<button type="submit" class="button" data-add><?php esc_html_e( 'Add', 'shawesome-security-headers' ); ?></button>
			</div>
		</div>
	</div>
	<?php
}

/**
 * Text a report shows for its blocked source.
 *
 * @param object $report Row of the report table.
 * @return string
 */
function shawesome_sh_blocked_label( $report ) {
	if ( 'inline' === $report->blocked ) {
		$labels = array(
			'script-src' => __( 'inline script', 'shawesome-security-headers' ),
			'style-src'  => __( 'inline style', 'shawesome-security-headers' ),
		);

		return isset( $labels[ $report->directive ] ) ? $labels[ $report->directive ] : __( 'inline code', 'shawesome-security-headers' );
	}

	return 'eval' === $report->blocked ? __( 'eval (inline code)', 'shawesome-security-headers' ) : $report->blocked;
}

/**
 * Pages of a report.
 *
 * @param object $report Row of the report table.
 * @return string[]
 */
function shawesome_sh_report_pages( $report ) {
	return array_values( array_filter( explode( "\n", (string) $report->pages ) ) );
}

/**
 * Render the suggestions from the open reports of the site policy: one-click
 * sources with Apply, risky ones (inline code, eval) with an explanation only.
 * Ignored reports can be brought back.
 *
 * @param array<int, object> $reports Reports of the site.
 */
function shawesome_sh_render_suggestions( $reports ) {
	$site    = wp_list_filter( $reports, array( 'policy' => 'site' ) );
	$open    = shawesome_sh_open_reports( $site, shawesome_sh_get_csp()['directives'] );
	$ignored = wp_list_filter( $site, array( 'status' => 'ignored' ) );
	?>
	<aside class="shawesome-sh-box shawesome-sh-suggestions">
		<h2><?php esc_html_e( 'Suggestions', 'shawesome-security-headers' ); ?></h2>
		<p class="shawesome-sh-box-intro">
			<?php
			/* translators: %d: number of days */
			echo esc_html( sprintf( __( 'From reports of the last %d days. Anyone can send reports, so apply only origins you recognize. Apply adds a source with the next save; Ignore hides it for good; Delete removes its reports.', 'shawesome-security-headers' ), shawesome_sh_get_preferences()['report_days'] ) );
			?>
		</p>
		<?php if ( ! $open ) : ?>
			<p class="shawesome-sh-suggestion"><?php esc_html_e( 'No open suggestions.', 'shawesome-security-headers' ); ?></p>
		<?php endif; ?>
		<?php foreach ( $open as $report ) : ?>
			<?php
			$suggestion = shawesome_sh_csp_suggestion( $report->policy, $report->directive, $report->blocked );
			$keyword    = array(
				'inline' => "'unsafe-inline'",
				'eval'   => "'unsafe-eval'",
			);
			$pages      = shawesome_sh_report_pages( $report );
			?>
			<div class="shawesome-sh-suggestion">
				<code class="shawesome-sh-suggestion-source"><?php echo esc_html( $suggestion ? $suggestion['source'] : ( isset( $keyword[ $report->blocked ] ) ? $keyword[ $report->blocked ] : $report->blocked ) ); ?></code>
				<span class="shawesome-sh-muted">
					<?php
					/* translators: 1: directive, 2: number of reports */
					echo esc_html( sprintf( _n( '%1$s · %2$s report', '%1$s · %2$s reports', (int) $report->count, 'shawesome-security-headers' ), $report->directive, number_format_i18n( (int) $report->count ) ) );
					?>
				</span>
				<?php if ( ! $suggestion ) : ?>
					<div class="shawesome-sh-risk">
						<strong>! <?php esc_html_e( 'Risky — not offered as one click.', 'shawesome-security-headers' ); ?></strong>
						<?php
						if ( $pages ) {
							/* translators: %s: path of a page */
							echo esc_html( sprintf( __( 'Better: move the code on %s into a file. Add the source by hand only if you accept the risk.', 'shawesome-security-headers' ), $pages[0] ) );
						} else {
							esc_html_e( 'Better: move the code into a file. Add the source by hand only if you accept the risk.', 'shawesome-security-headers' );
						}
						?>
					</div>
				<?php endif; ?>
				<div class="shawesome-sh-report-actions">
					<?php if ( $suggestion ) : ?>
						<button type="submit" form="shawesome-sh-csp-form" name="accept[]" value="<?php echo esc_attr( $report->id ); ?>" class="button button-primary" data-apply data-undo-label="<?php esc_attr_e( 'Undo', 'shawesome-security-headers' ); ?>"><?php esc_html_e( 'Apply', 'shawesome-security-headers' ); ?></button>
					<?php endif; ?>
					<?php shawesome_sh_render_report_buttons( $report, array( 'ignore', 'delete' ) ); ?>
				</div>
				<?php if ( $suggestion ) : ?>
					<p class="shawesome-sh-applied" hidden><?php esc_html_e( 'Added with the next save.', 'shawesome-security-headers' ); ?></p>
				<?php endif; ?>
			</div>
		<?php endforeach; ?>
		<?php if ( $ignored ) : ?>
			<details class="shawesome-sh-suggestion">
				<summary>
					<?php
					/* translators: %d: number of ignored reports */
					echo esc_html( sprintf( __( 'Ignored (%d)', 'shawesome-security-headers' ), count( $ignored ) ) );
					?>
				</summary>
				<?php foreach ( $ignored as $report ) : ?>
					<p><code><?php echo esc_html( $report->directive . ' ' . shawesome_sh_blocked_label( $report ) ); ?></code></p>
					<?php shawesome_sh_render_report_buttons( $report, array( 'undo', 'delete' ) ); ?>
				<?php endforeach; ?>
			</details>
		<?php endif; ?>
	</aside>
	<?php
}

/**
 * Render the buttons of a report.
 *
 * @param object   $report  Row of the report table.
 * @param string[] $actions Actions: ignore, undo, delete.
 */
function shawesome_sh_render_report_buttons( $report, $actions ) {
	$labels = array(
		'ignore' => __( 'Ignore', 'shawesome-security-headers' ),
		'undo'   => __( 'Show again', 'shawesome-security-headers' ),
		'delete' => __( 'Delete', 'shawesome-security-headers' ),
	);
	?>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_report' ) ); ?>" class="shawesome-sh-report-actions">
		<?php wp_nonce_field( 'shawesome_sh_report_' . $report->id ); ?>
		<input type="hidden" name="report" value="<?php echo esc_attr( $report->id ); ?>">
		<?php foreach ( $actions as $do ) : ?>
			<button type="submit" name="do" value="<?php echo esc_attr( $do ); ?>" class="<?php echo esc_attr( 'delete' === $do ? 'button-link button-link-delete' : 'button' ); ?>"><?php echo esc_html( $labels[ $do ] ); ?></button>
		<?php endforeach; ?>
	</form>
	<?php
}

/**
 * Act on a report of the current site (posted to admin-post.php?action=shawesome_sh_report):
 * ignore it, show it again, or delete it. Suggestions are applied with the
 * policy form, see shawesome_sh_csp_from_post().
 */
function shawesome_sh_report_action() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}

	$id = isset( $_POST['report'] ) ? absint( $_POST['report'] ) : 0;
	$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
	check_admin_referer( 'shawesome_sh_report_' . $id );

	$status = array(
		'ignore' => 'ignored',
		'undo'   => 'open',
	);

	if ( shawesome_sh_get_report( $id ) ) {
		if ( 'delete' === $do ) {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			$wpdb->delete( shawesome_sh_reports_table(), array( 'id' => $id ), array( '%d' ) );
		} elseif ( isset( $status[ $do ] ) ) {
			shawesome_sh_set_report_status( $id, $status[ $do ] );
		}
	}

	wp_safe_redirect( shawesome_sh_page_url( array( 'tab' => 'csp' ) ) );
	exit;
}
add_action( 'admin_post_shawesome_sh_report', 'shawesome_sh_report_action' );

/**
 * Render the tab "Content Security Policy" of a site.
 */
function shawesome_sh_render_csp() {
	$csp     = shawesome_sh_get_csp();
	$network = shawesome_sh_get_csp_network();
	$probe   = shawesome_sh_get_probe();
	$found   = shawesome_sh_csp_external( isset( $probe['pages']['headers'] ) ? $probe['pages']['headers'] : array() );
	$key     = 'shawesome_sh_csp_invalid_' . get_current_user_id();
	$invalid = (array) get_transient( $key );
	$reports = shawesome_sh_get_reports(
		get_current_blog_id(),
		array(
			'policy'    => '',
			'directive' => '',
			'days'      => 0,
			'search'    => '',
		)
	);
	$open    = shawesome_sh_open_reports( $reports, $csp['directives'] );
	$unset   = array_keys( array_filter( $csp['directives'], 'shawesome_sh_is_empty_string' ) );
	$scripts = '' === $csp['directives']['script-src'] ? $csp['directives']['default-src'] : $csp['directives']['script-src'];

	$network_suggestions = shawesome_sh_csp_site_suggestions( $csp );

	delete_transient( $key );
	?>
	<div class="shawesome-sh-columns">
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_save_csp' ) ); ?>" class="shawesome-sh-csp" id="shawesome-sh-csp-form">
			<?php wp_nonce_field( 'shawesome_sh_save_csp' ); ?>

			<?php shawesome_sh_render_csp_arrival(); ?>

			<?php if ( $open && '' !== $csp['mode'] ) : ?>
				<div class="notice notice-warning inline">
					<p>
						<?php
						/* translators: %d: number of open violations */
						echo esc_html( sprintf( _n( '%d open violation. In Enforce, browsers block it. Apply or ignore the suggestions first.', '%d open violations. In Enforce, browsers block them. Apply or ignore the suggestions first.', count( $open ), 'shawesome-security-headers' ), count( $open ) ) );
						?>
					</p>
				</div>
			<?php endif; ?>

			<?php if ( false !== strpos( $scripts, "'unsafe-inline'" ) ) : ?>
				<details class="notice notice-info inline shawesome-sh-protect">
					<summary><?php esc_html_e( "script-src allows 'unsafe-inline': partial protection against cross-site scripting.", 'shawesome-security-headers' ); ?></summary>
					<p><?php esc_html_e( "This policy is an allowlist. As long as script-src contains 'unsafe-inline', injected inline scripts still run, so it only partly protects against cross-site scripting. It does stop scripts and data from loading from hosts you did not allow.", 'shawesome-security-headers' ); ?></p>
				</details>
			<?php endif; ?>

			<?php shawesome_sh_render_csp_mode( $csp['mode'] ); ?>

			<div class="shawesome-sh-box">
				<h2><?php esc_html_e( 'HTTPS', 'shawesome-security-headers' ); ?></h2>
				<div class="shawesome-sh-box-body">
					<label class="shawesome-sh-choice">
						<input type="checkbox" name="upgrade" value="1" <?php checked( $csp['upgrade'] ); ?>>
						<span>
							<code class="shawesome-sh-strong">upgrade-insecure-requests</code>
							<span class="shawesome-sh-choice-desc"><?php echo esc_html( shawesome_sh_csp_directive_texts()['upgrade-insecure-requests'] ); ?></span>
						</span>
					</label>
					<?php if ( ! shawesome_sh_uses_https() ) : ?>
						<p class="shawesome-sh-muted"><?php esc_html_e( 'This site does not use HTTPS. Resources that are not available over HTTPS stop loading.', 'shawesome-security-headers' ); ?></p>
					<?php endif; ?>
				</div>
			</div>

			<div class="shawesome-sh-box">
				<h2><?php esc_html_e( 'Directives', 'shawesome-security-headers' ); ?></h2>
				<p class="shawesome-sh-box-intro">
					<?php
					echo wp_kses(
						/* translators: 1-3: example sources */
						sprintf( __( 'Enter one source per entry, e.g. %1$s, %2$s or %3$s. Press Enter to add.', 'shawesome-security-headers' ), '<code>https://cdn.example.com</code>', "<code>'self'</code>", '<code>data:</code>' ),
						array( 'code' => array() )
					);
					?>
				</p>
				<?php
				foreach ( $csp['directives'] as $directive => $value ) {
					$suggested = isset( $network_suggestions['shown'][ $directive ] ) ? $network_suggestions['shown'][ $directive ] : array();
					$hidden    = isset( $network_suggestions['hidden'][ $directive ] ) ? $network_suggestions['hidden'][ $directive ] : 0;

					if ( '' !== $value || ! empty( $invalid[ $directive ] ) || $suggested || $hidden ) {
						shawesome_sh_render_directive( $directive, $value, isset( $invalid[ $directive ] ) ? $invalid[ $directive ] : array(), 'directives', $suggested, $hidden );
					}
				}
				shawesome_sh_render_add_directive( array_diff( $unset, array_keys( $network_suggestions['shown'] + $network_suggestions['hidden'] ) ) );
				?>
				<p class="screen-reader-text" role="status" data-suggest-status data-added="<?php /* translators: %s: source */ esc_attr_e( '%s added. It is saved with the next save.', 'shawesome-security-headers' ); ?>" data-undone="<?php /* translators: %s: source */ esc_attr_e( '%s will not be added.', 'shawesome-security-headers' ); ?>" data-hidden="<?php /* translators: %s: source */ esc_attr_e( 'Suggestion %s hidden. It is saved with the next save.', 'shawesome-security-headers' ); ?>" data-shown="<?php /* translators: %s: source */ esc_attr_e( 'Suggestion %s shown again.', 'shawesome-security-headers' ); ?>"></p>
			</div>

			<?php foreach ( array( 'Content-Security-Policy', 'Content-Security-Policy-Report-Only' ) as $name ) : ?>
				<?php if ( ! empty( $found[ $name ] ) ) : ?>
					<div class="shawesome-sh-box">
						<h2><?php esc_html_e( 'Set externally', 'shawesome-security-headers' ); ?></h2>
						<div class="shawesome-sh-box-body">
							<pre class="shawesome-sh-preview"><code><?php echo esc_html( $name . ': ' . $found[ $name ] ); ?></code></pre>
							<p><?php esc_html_e( 'The server, a CDN or another plugin sends this policy as well. The plugin cannot change or remove it; browsers apply both.', 'shawesome-security-headers' ); ?></p>
						</div>
					</div>
				<?php endif; ?>
			<?php endforeach; ?>

			<?php if ( '' !== $network['mode'] ) : ?>
				<div class="shawesome-sh-box">
					<h2><?php esc_html_e( 'Set by the network', 'shawesome-security-headers' ); ?></h2>
					<div class="shawesome-sh-box-body">
						<pre class="shawesome-sh-preview"><code><?php echo esc_html( shawesome_sh_csp_policy( $network['directives'] ) ); ?></code></pre>
						<p>
							<?php
							/* translators: %s: mode of the policy */
							echo esc_html( sprintf( __( 'The network adds this policy (%s). The policy of the site cannot weaken it.', 'shawesome-security-headers' ), shawesome_sh_csp_mode_texts( true )[ $network['mode'] ]['label'] ) );
							?>
						</p>
					</div>
				</div>
			<?php endif; ?>

			<?php shawesome_sh_render_csp_output( $csp ); ?>

			<dialog class="shawesome-sh-dialog" aria-labelledby="shawesome-sh-confirm-title">
				<h2 id="shawesome-sh-confirm-title"><?php esc_html_e( 'Save the policy?', 'shawesome-security-headers' ); ?></h2>
				<p><?php esc_html_e( 'Browsers get this header with the next page they load:', 'shawesome-security-headers' ); ?></p>
				<div class="shawesome-sh-output" data-confirm-output></div>
				<div class="shawesome-sh-dialog__buttons">
					<button type="button" class="button" data-cancel autofocus><?php esc_html_e( 'Cancel', 'shawesome-security-headers' ); ?></button>
					<button type="button" class="button button-primary" data-confirm><?php esc_html_e( 'Save Changes', 'shawesome-security-headers' ); ?></button>
				</div>
			</dialog>
		</form>

		<div class="shawesome-sh-sticky shawesome-sh-side">
			<div class="shawesome-sh-box">
				<h2><?php esc_html_e( 'Before you save', 'shawesome-security-headers' ); ?></h2>
				<div class="shawesome-sh-box-body">
					<p><?php esc_html_e( 'In Enforce, browsers block everything the policy does not allow. Check the preview, and save only sources you recognize.', 'shawesome-security-headers' ); ?></p>
					<button type="submit" form="shawesome-sh-csp-form" class="button button-primary"><?php esc_html_e( 'Save Changes', 'shawesome-security-headers' ); ?></button>
				</div>
			</div>
			<?php shawesome_sh_render_suggestions( $reports ); ?>
		</div>
	</div>
	<?php
}

/**
 * Render the row to add a directive that is not set.
 *
 * @param string[] $directives Directives that are not set.
 */
function shawesome_sh_render_add_directive( $directives ) {
	if ( ! $directives ) {
		return;
	}
	?>
	<div class="shawesome-sh-directive">
		<label for="shawesome-sh-new-directive" class="shawesome-sh-directive-about"><?php esc_html_e( 'Add directive', 'shawesome-security-headers' ); ?></label>
		<div class="shawesome-sh-add">
			<select id="shawesome-sh-new-directive" name="new_directive">
				<option value=""><?php esc_html_e( 'Choose…', 'shawesome-security-headers' ); ?></option>
				<?php foreach ( $directives as $directive ) : ?>
					<option value="<?php echo esc_attr( $directive ); ?>"><?php echo esc_html( $directive ); ?></option>
				<?php endforeach; ?>
			</select>
			<label for="shawesome-sh-new-sources" class="screen-reader-text"><?php esc_html_e( 'Sources of the new directive', 'shawesome-security-headers' ); ?></label>
			<input type="text" id="shawesome-sh-new-sources" name="new_sources" class="regular-text code" placeholder="<?php esc_attr_e( 'Add source…', 'shawesome-security-headers' ); ?>" autocomplete="off">
			<button type="submit" class="button"><?php esc_html_e( 'Add', 'shawesome-security-headers' ); ?></button>
		</div>
	</div>
	<?php
}

/**
 * Whether a value is an empty string; for filtering directives that are not
 * set.
 *
 * @param string $value Value.
 * @return bool
 */
function shawesome_sh_is_empty_string( $value ) {
	return '' === $value;
}

/**
 * Save the policy of the network (posted to admin-post.php?action=shawesome_sh_save_csp_network).
 * Checkboxes post their value when checked; frame-ancestors is a select. The
 * recommended sources for the sites post their chips like a site policy;
 * invalid ones are shown once more with the reason.
 */
function shawesome_sh_save_csp_network() {
	if ( ! current_user_can( 'manage_network_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this network.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_save_csp_network' );

	$csp  = shawesome_sh_get_csp_network();
	$mode = isset( $_POST['mode'] ) ? sanitize_key( wp_unslash( $_POST['mode'] ) ) : null;

	if ( in_array( $mode, shawesome_sh_csp_modes(), true ) ) {
		$csp['mode'] = $mode;
	}

	foreach ( shawesome_sh_csp_network_directives() as $directive => $definition ) {
		$value = isset( $_POST['directives'][ $directive ] ) ? sanitize_text_field( wp_unslash( $_POST['directives'][ $directive ] ) ) : '';

		$csp['directives'][ $directive ] = in_array( $value, $definition['values'], true ) ? $value : '';
	}

	update_site_option( SHAWESOME_SH_CSP_NETWORK_OPTION, $csp );

	$current = array_merge( array_fill_keys( array_keys( shawesome_sh_csp_directives() ), '' ), shawesome_sh_get_csp_suggestions() );

	list( $suggestions, $invalid ) = shawesome_sh_csp_parse_post( 'suggestions', $current, 'shawesome_sh_csp_valid_suggestion', 'shawesome_sh_csp_suggestion_error' );

	update_site_option( SHAWESOME_SH_CSP_SUGGESTIONS_OPTION, array_filter( $suggestions ) );
	set_transient( 'shawesome_sh_csp_invalid_' . get_current_user_id(), $invalid, MINUTE_IN_SECONDS );

	// Check all sites again, so their results show whether the new policy arrives.
	delete_site_option( SHAWESOME_SH_PROBE_OPTION . '_offset' );
	wp_schedule_single_event( time(), SHAWESOME_SH_PROBE_OPTION );

	wp_safe_redirect(
		shawesome_sh_network_page_url(
			array(
				'tab'     => 'csp',
				'updated' => 'settings',
			)
		)
	);
	exit;
}
add_action( 'admin_post_shawesome_sh_save_csp_network', 'shawesome_sh_save_csp_network' );

/**
 * Render the tab "Content Security Policy" of the network: the mode and the
 * hardening directives every site gets as a separate policy.
 */
function shawesome_sh_render_csp_network() {
	$csp   = shawesome_sh_get_csp_network();
	$texts = shawesome_sh_csp_directive_texts();
	$about = array(
		'object-src'                => __( 'Blocks <object> and <embed> plugins. Nothing on a normal WordPress site needs them.', 'shawesome-security-headers' ),
		'base-uri'                  => __( 'Stops injected <base> tags from redirecting relative URLs.', 'shawesome-security-headers' ),
		'upgrade-insecure-requests' => $texts['upgrade-insecure-requests'],
	);
	?>
	<div class="notice notice-info inline">
		<p><?php esc_html_e( 'The network policy is sent as its own policy on every site. Sites can add their own policy on top, but cannot weaken this one; browsers apply all policies at once. It contains hardening directives only, so it does not block normal content.', 'shawesome-security-headers' ); ?></p>
	</div>

	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_save_csp_network' ) ); ?>" class="shawesome-sh-csp">
		<?php wp_nonce_field( 'shawesome_sh_save_csp_network' ); ?>
		<?php shawesome_sh_render_csp_mode( $csp['mode'], true ); ?>

		<div class="shawesome-sh-box">
			<h2><?php esc_html_e( 'Hardening directives', 'shawesome-security-headers' ); ?></h2>
			<?php foreach ( shawesome_sh_csp_network_directives() as $directive => $definition ) : ?>
				<div class="shawesome-sh-box-row">
					<?php if ( isset( $about[ $directive ] ) ) : ?>
						<?php $value = $definition['values'][0]; ?>
						<label class="shawesome-sh-choice">
							<input type="checkbox" name="directives[<?php echo esc_attr( $directive ); ?>]" value="<?php echo esc_attr( $value ); ?>" <?php checked( $csp['directives'][ $directive ], $value ); ?>>
							<span>
								<code class="shawesome-sh-strong"><?php echo esc_html( 'on' === $value ? $directive : $directive . ' ' . $value ); ?></code>
								<span class="shawesome-sh-choice-desc"><?php echo esc_html( $about[ $directive ] ); ?></span>
							</span>
						</label>
					<?php else : ?>
						<label for="shawesome-sh-csp-<?php echo esc_attr( $directive ); ?>"><code class="shawesome-sh-strong"><?php echo esc_html( $directive ); ?></code></label>
						<select id="shawesome-sh-csp-<?php echo esc_attr( $directive ); ?>" name="directives[<?php echo esc_attr( $directive ); ?>]" aria-describedby="shawesome-sh-csp-<?php echo esc_attr( $directive ); ?>-description">
							<option value="" <?php selected( $csp['directives'][ $directive ], '' ); ?>><?php esc_html_e( 'Not set', 'shawesome-security-headers' ); ?></option>
							<?php foreach ( $definition['values'] as $value ) : ?>
								<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $csp['directives'][ $directive ], $value ); ?>><?php echo esc_html( $value ); ?></option>
							<?php endforeach; ?>
						</select>
						<p class="shawesome-sh-choice-desc" id="shawesome-sh-csp-<?php echo esc_attr( $directive ); ?>-description"><?php echo esc_html( $texts[ $directive ] ); ?></p>
					<?php endif; ?>
				</div>
			<?php endforeach; ?>
		</div>

		<div class="shawesome-sh-box">
			<h2><?php esc_html_e( 'Recommended sources', 'shawesome-security-headers' ); ?></h2>
			<p class="shawesome-sh-box-intro"><?php esc_html_e( 'Sources the sites of the network commonly need, such as a shared CDN or font service. Each site sees them as suggestions in its own policy and decides whether to add them; nothing is added automatically. Only hosts and schemes can be suggested.', 'shawesome-security-headers' ); ?></p>
			<?php
			$suggestions = shawesome_sh_get_csp_suggestions();
			$key         = 'shawesome_sh_csp_invalid_' . get_current_user_id();
			$invalid     = (array) get_transient( $key );
			delete_transient( $key );

			foreach ( array_keys( shawesome_sh_csp_directives() ) as $directive ) {
				if ( isset( $suggestions[ $directive ] ) || ! empty( $invalid[ $directive ] ) ) {
					shawesome_sh_render_directive( $directive, isset( $suggestions[ $directive ] ) ? $suggestions[ $directive ] : '', isset( $invalid[ $directive ] ) ? $invalid[ $directive ] : array(), 'suggestions' );
				}
			}
			shawesome_sh_render_add_directive( array_diff( array_keys( shawesome_sh_csp_directives() ), array_keys( $suggestions ), array( 'object-src', 'base-uri', 'frame-ancestors' ) ) );
			?>
		</div>

		<?php
		shawesome_sh_render_csp_preview(
			__( 'Header sent on every site', 'shawesome-security-headers' ),
			shawesome_sh_csp_headers(
				array(
					'mode'       => '',
					'directives' => array(),
				),
				$csp,
				false,
				shawesome_sh_report_urls(),
				shawesome_sh_uses_https()
			)
		);
		submit_button( __( 'Save Changes', 'shawesome-security-headers' ) );
		?>
	</form>
	<?php
}

/**
 * Delete the reports of the current site, or of all sites from the network
 * admin (posted to admin-post.php?action=shawesome_sh_clear_reports).
 */
function shawesome_sh_clear_reports() {
	$network = isset( $_POST['network'] ) && is_multisite();

	if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_clear_reports' );

	global $wpdb;
	if ( $network ) {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', shawesome_sh_reports_table() ) );
	} else {
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		$wpdb->delete( shawesome_sh_reports_table(), array( 'blog_id' => get_current_blog_id() ), array( '%d' ) );
	}

	$args = array(
		'tab'     => 'reports',
		'updated' => 'cleared',
	);
	wp_safe_redirect( $network ? shawesome_sh_network_page_url( $args ) : shawesome_sh_page_url( $args ) );
	exit;
}
add_action( 'admin_post_shawesome_sh_clear_reports', 'shawesome_sh_clear_reports' );

/**
 * Periods of the report filter, in days, up to the retention period.
 *
 * @param int $max Retention period in days.
 * @return array<int, string> Days => label.
 */
function shawesome_sh_report_periods( $max ) {
	$periods = array( 1 => __( 'Last 24 hours', 'shawesome-security-headers' ) );

	foreach ( array_unique( array( 7, $max ) ) as $days ) {
		/* translators: %d: number of days */
		$periods[ $days ] = sprintf( __( 'Last %d days', 'shawesome-security-headers' ), $days );
	}

	return $periods;
}

/**
 * Render the tab "Reports": violations by directive and blocked source with
 * the pages they occurred on, filtered by directive, period and a search in
 * sources and pages. On a site, its reports of both policies; in the network
 * admin, the reports of all sites.
 *
 * @param int $blog_id Site ID, 0 for all sites.
 */
function shawesome_sh_render_reports( $blog_id ) {
	$network = 0 === $blog_id;
	// In the network admin the longest period any site can keep reports for.
	$max     = $network ? max( shawesome_sh_retention_choices() ) : shawesome_sh_get_preferences()['report_days'];
	$periods = shawesome_sh_report_periods( $max );

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- display only.
	$days   = isset( $_GET['days'] ) ? absint( $_GET['days'] ) : $max;
	$filter = array(
		'policy'    => isset( $_GET['policy'] ) ? sanitize_key( wp_unslash( $_GET['policy'] ) ) : '',
		'directive' => isset( $_GET['directive'] ) ? sanitize_key( wp_unslash( $_GET['directive'] ) ) : '',
		'days'      => isset( $periods[ $days ] ) ? $days : $max,
		'search'    => isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '',
	);
	// phpcs:enable

	$table = new Shawesome_SH_Reports_Table( $blog_id, $filter );
	$table->prepare_items();

	$directives = array_unique( array_merge( array_keys( shawesome_sh_csp_directives() ), $table->directives ) );
	$policies   = array(
		'site'    => __( 'Site', 'shawesome-security-headers' ),
		'network' => __( 'Network', 'shawesome-security-headers' ),
	);

	sort( $directives );

	// Opening the tab marks the reports as seen, so the notice about new ones goes away.
	if ( $network ) {
		update_site_option( 'shawesome_sh_reports_seen', time() );
	} else {
		update_option( 'shawesome_sh_reports_seen', time(), false );
	}

	if ( ! $network && '' === shawesome_sh_get_csp()['mode'] && '' === shawesome_sh_get_csp_network()['mode'] ) {
		printf( '<div class="notice notice-info inline"><p>%s</p></div>', esc_html__( 'Content Security Policy is off, so browsers send no reports.', 'shawesome-security-headers' ) );
	}

	if ( ! $network && ! shawesome_sh_get_preferences()['reports'] ) {
		printf(
			'<div class="notice notice-info inline"><p>%s <a href="%s">%s</a></p></div>',
			esc_html__( 'Reports of the site policy are turned off.', 'shawesome-security-headers' ),
			esc_url( shawesome_sh_page_url( array( 'tab' => 'settings' ) ) ),
			esc_html__( 'Change in Settings', 'shawesome-security-headers' )
		);
	}

	shawesome_sh_render_report_chart( shawesome_sh_get_report_days( $blog_id, $filter['policy'], $max ) );
	?>
	<div class="shawesome-sh-toolbar">
		<form method="get" class="shawesome-sh-toolbar-filters">
			<input type="hidden" name="page" value="shawesome-security-headers">
			<input type="hidden" name="tab" value="reports">
			<label for="shawesome-sh-filter-directive" class="screen-reader-text"><?php esc_html_e( 'Directive', 'shawesome-security-headers' ); ?></label>
			<select id="shawesome-sh-filter-directive" name="directive">
				<option value=""><?php esc_html_e( 'All directives', 'shawesome-security-headers' ); ?></option>
				<?php foreach ( $directives as $directive ) : ?>
					<option value="<?php echo esc_attr( $directive ); ?>" <?php selected( $filter['directive'], $directive ); ?>><?php echo esc_html( $directive ); ?></option>
				<?php endforeach; ?>
			</select>
			<label for="shawesome-sh-filter-days" class="screen-reader-text"><?php esc_html_e( 'Period', 'shawesome-security-headers' ); ?></label>
			<select id="shawesome-sh-filter-days" name="days">
				<?php foreach ( $periods as $value => $label ) : ?>
					<option value="<?php echo esc_attr( (string) $value ); ?>" <?php selected( $filter['days'], $value ); ?>><?php echo esc_html( $label ); ?></option>
				<?php endforeach; ?>
			</select>
			<?php if ( shawesome_sh_network_active() ) : ?>
				<label for="shawesome-sh-filter-policy" class="screen-reader-text"><?php esc_html_e( 'Policy', 'shawesome-security-headers' ); ?></label>
				<select id="shawesome-sh-filter-policy" name="policy">
					<option value=""><?php esc_html_e( 'All policies', 'shawesome-security-headers' ); ?></option>
					<?php foreach ( $policies as $value => $label ) : ?>
						<option value="<?php echo esc_attr( $value ); ?>" <?php selected( $filter['policy'], $value ); ?>><?php echo esc_html( $label ); ?></option>
					<?php endforeach; ?>
				</select>
			<?php endif; ?>
			<label for="shawesome-sh-filter-search" class="screen-reader-text"><?php esc_html_e( 'Search host or page', 'shawesome-security-headers' ); ?></label>
			<input type="search" id="shawesome-sh-filter-search" name="s" value="<?php echo esc_attr( $filter['search'] ); ?>" placeholder="<?php esc_attr_e( 'Search host or page…', 'shawesome-security-headers' ); ?>">
			<?php submit_button( __( 'Filter', 'shawesome-security-headers' ), 'secondary', '', false ); ?>
		</form>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php?action=shawesome_sh_clear_reports' ) ); ?>">
			<?php wp_nonce_field( 'shawesome_sh_clear_reports' ); ?>
			<?php if ( $network ) : ?>
				<input type="hidden" name="network" value="1">
			<?php endif; ?>
			<?php submit_button( $network ? __( 'Clear reports of all sites', 'shawesome-security-headers' ) : __( 'Clear reports', 'shawesome-security-headers' ), 'delete', 'submit', false ); ?>
		</form>
	</div>

	<?php $table->views(); ?>
	<form method="get">
		<?php
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- the current view, passed on.
		foreach ( array( 'page', 'tab', 'directive', 'days', 'policy', 's', 'report_status', 'orderby', 'order' ) as $name ) {
			if ( isset( $_GET[ $name ] ) ) {
				printf( '<input type="hidden" name="%s" value="%s">', esc_attr( $name ), esc_attr( sanitize_text_field( wp_unslash( $_GET[ $name ] ) ) ) );
			}
		}
		// phpcs:enable
		$table->display();
		?>
	</form>

	<ul class="shawesome-sh-legend">
		<li><?php esc_html_e( 'Count: reports received, not visitors. One page view can send several reports.', 'shawesome-security-headers' ); ?></li>
		<li><?php esc_html_e( 'Pages: the first ten pages it occurred on, without query strings.', 'shawesome-security-headers' ); ?></li>
		<li><?php esc_html_e( 'Allowed now: the current policy of the site allows it, for example after adding the source.', 'shawesome-security-headers' ); ?></li>
		<li>
			<?php
			if ( $network ) {
				esc_html_e( 'Rows are deleted after Last seen, after the retention period each site sets. No IP addresses are stored.', 'shawesome-security-headers' );
			} else {
				/* translators: %d: number of days */
				echo esc_html( sprintf( __( 'Rows are deleted %d days after Last seen. No IP addresses are stored.', 'shawesome-security-headers' ), $max ) );
			}
			?>
		</li>
	</ul>
	<?php
}

/**
 * Render the chart of the reports per day of the retention period as
 * inline SVG, with a table as text alternative. Reports dropped by the
 * limit per minute are stacked on top in gray.
 *
 * @param array<string, array{hits: int, dropped: int}> $days Result of shawesome_sh_get_report_days().
 */
function shawesome_sh_render_report_chart( $days ) {
	$hits    = array_sum( wp_list_pluck( $days, 'hits' ) );
	$dropped = array_sum( wp_list_pluck( $days, 'dropped' ) );
	$peak    = 0;

	foreach ( $days as $day ) {
		$peak = max( $peak, $day['hits'] + $day['dropped'] );
	}

	// Round the top of the axis up to 1, 2 or 5 times a power of ten.
	$top = 1;
	while ( $top < $peak ) {
		$top *= in_array( (int) substr( (string) $top, 0, 1 ), array( 2 ), true ) ? 2.5 : 2;
	}
	$top = (int) $top;

	$width  = 720;
	$left   = 40;
	$bottom = 150;
	$height = 140;
	$slot   = ( $width - $left ) / count( $days );
	$keys   = array_keys( $days );
	$labels = array( 0, (int) floor( count( $days ) / 2 ), count( $days ) - 1 );
	$format = __( 'M j', 'shawesome-security-headers' );
	?>
	<figure class="shawesome-sh-box shawesome-sh-chart">
		<figcaption class="shawesome-sh-box-head">
			<h2><?php esc_html_e( 'Reports per day', 'shawesome-security-headers' ); ?></h2>
			<span class="shawesome-sh-muted">
				<?php
				/* translators: 1: number of reports, 2: number of days */
				echo esc_html( sprintf( _n( '%1$s report in the last %2$d days', '%1$s reports in the last %2$d days', $hits, 'shawesome-security-headers' ), number_format_i18n( $hits ), count( $days ) ) );
				if ( $dropped ) {
					echo ' · ';
					/* translators: %s: number of reports */
					echo esc_html( sprintf( _n( '%s dropped by the limit', '%s dropped by the limit', $dropped, 'shawesome-security-headers' ), number_format_i18n( $dropped ) ) );
				}
				?>
			</span>
		</figcaption>
		<?php if ( ! $hits && ! $dropped ) : ?>
			<p class="shawesome-sh-chart__empty"><?php esc_html_e( 'No reports in this period.', 'shawesome-security-headers' ); ?></p>
		<?php else : ?>
			<svg class="shawesome-sh-chart__svg" viewBox="0 0 <?php echo (int) $width; ?> 170" aria-hidden="true" focusable="false">
				<?php foreach ( array( 1, 2 ) as $part ) : ?>
					<line x1="<?php echo (int) $left; ?>" y1="<?php echo (int) ( $bottom - $height * $part / 2 ); ?>" x2="<?php echo (int) $width; ?>" y2="<?php echo (int) ( $bottom - $height * $part / 2 ); ?>" class="shawesome-sh-chart__grid"></line>
					<text x="<?php echo (int) ( $left - 6 ); ?>" y="<?php echo (int) ( $bottom - $height * $part / 2 + 3 ); ?>" text-anchor="end"><?php echo esc_html( number_format_i18n( $top * $part / 2, $top < 2 ? 1 : 0 ) ); ?></text>
				<?php endforeach; ?>
				<line x1="<?php echo (int) $left; ?>" y1="<?php echo (int) $bottom; ?>" x2="<?php echo (int) $width; ?>" y2="<?php echo (int) $bottom; ?>" class="shawesome-sh-chart__axis"></line>
				<text x="<?php echo (int) ( $left - 6 ); ?>" y="<?php echo (int) ( $bottom + 3 ); ?>" text-anchor="end">0</text>
				<?php foreach ( $keys as $index => $key ) : ?>
					<?php
					$x       = $left + $index * $slot + 2;
					$bar     = $slot - 4;
					$h_hits  = $days[ $key ]['hits'] / $top * $height;
					$h_drop  = $days[ $key ]['dropped'] / $top * $height;
					$time    = (int) strtotime( $key . ' 12:00' );
					$tooltip = sprintf(
						/* translators: 1: date, 2: number of reports, 3: number of dropped reports */
						__( '%1$s: %2$s reports, %3$s dropped', 'shawesome-security-headers' ),
						date_i18n( $format, $time ),
						number_format_i18n( $days[ $key ]['hits'] ),
						number_format_i18n( $days[ $key ]['dropped'] )
					);
					?>
					<g<?php echo count( $days ) - 1 === $index ? ' class="is-today"' : ''; ?>>
						<title><?php echo esc_html( $tooltip ); ?></title>
						<rect x="<?php echo esc_attr( (string) $x ); ?>" y="<?php echo (int) ( $bottom - $height ); ?>" width="<?php echo esc_attr( (string) $bar ); ?>" height="<?php echo (int) $height; ?>" class="shawesome-sh-chart__hover"></rect>
						<?php if ( $h_hits > 0 ) : ?>
							<rect x="<?php echo esc_attr( (string) $x ); ?>" y="<?php echo esc_attr( (string) ( $bottom - $h_hits ) ); ?>" width="<?php echo esc_attr( (string) $bar ); ?>" height="<?php echo esc_attr( (string) $h_hits ); ?>" class="shawesome-sh-chart__hits"></rect>
						<?php endif; ?>
						<?php if ( $h_drop > 0 ) : ?>
							<rect x="<?php echo esc_attr( (string) $x ); ?>" y="<?php echo esc_attr( (string) ( $bottom - $h_hits - $h_drop ) ); ?>" width="<?php echo esc_attr( (string) $bar ); ?>" height="<?php echo esc_attr( (string) $h_drop ); ?>" class="shawesome-sh-chart__dropped"></rect>
						<?php endif; ?>
					</g>
					<?php if ( in_array( $index, $labels, true ) ) : ?>
						<?php
						$anchor = array(
							0                  => array( $x, 'start' ),
							count( $days ) - 1 => array( $x + $bar, 'end' ),
						);
						$anchor = isset( $anchor[ $index ] ) ? $anchor[ $index ] : array( $x + $bar / 2, 'middle' );
						?>
						<text x="<?php echo esc_attr( (string) $anchor[0] ); ?>" y="<?php echo (int) ( $bottom + 16 ); ?>" text-anchor="<?php echo esc_attr( $anchor[1] ); ?>"><?php echo esc_html( count( $days ) - 1 === $index ? __( 'Today', 'shawesome-security-headers' ) : date_i18n( $format, $time ) ); ?></text>
					<?php endif; ?>
				<?php endforeach; ?>
			</svg>
			<?php if ( $dropped ) : ?>
				<p class="shawesome-sh-chart__legend">
					<span class="is-hits"><?php esc_html_e( 'Reports', 'shawesome-security-headers' ); ?></span>
					<span class="is-dropped">
						<?php
						/* translators: %d: number of reports per minute */
						echo esc_html( sprintf( __( 'Dropped: more than %d reports per minute', 'shawesome-security-headers' ), SHAWESOME_SH_REPORTS_PER_MINUTE ) );
						?>
					</span>
				</p>
			<?php endif; ?>
			<details class="shawesome-sh-chart__table">
				<summary><?php esc_html_e( 'Show as table', 'shawesome-security-headers' ); ?></summary>
				<table class="shawesome-sh-table">
					<thead>
						<tr>
							<th scope="col"><?php esc_html_e( 'Day', 'shawesome-security-headers' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Reports', 'shawesome-security-headers' ); ?></th>
							<th scope="col"><?php esc_html_e( 'Dropped', 'shawesome-security-headers' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( array_reverse( $days, true ) as $key => $day ) : ?>
							<tr>
								<th scope="row"><?php echo esc_html( date_i18n( get_option( 'date_format' ), (int) strtotime( $key . ' 12:00' ) ) ); ?></th>
								<td><?php echo esc_html( number_format_i18n( $day['hits'] ) ); ?></td>
								<td><?php echo esc_html( number_format_i18n( $day['dropped'] ) ); ?></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			</details>
		<?php endif; ?>
	</figure>
	<?php
}

/**
 * Run a bulk or row action on the Reports tab: ignore, show again or delete
 * the selected reports, of the current site or, in the network admin, of any
 * site. Runs before the page is rendered.
 *
 * @param bool $network Whether the action comes from the network admin.
 */
function shawesome_sh_report_bulk( $network ) {
	$table  = new Shawesome_SH_Reports_Table();
	$action = $table->current_action();
	$status = array(
		'ignore' => 'ignored',
		'undo'   => 'open',
	);

	if ( 'delete' !== $action && ! isset( $status[ $action ] ) ) {
		return;
	}

	check_admin_referer( 'bulk-reports' );
	if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}

	global $wpdb;
	$ids = isset( $_REQUEST['report'] ) ? array_map( 'absint', (array) wp_unslash( $_REQUEST['report'] ) ) : array();

	foreach ( $ids as $id ) {
		$where = array( 'id' => $id ) + ( $network ? array() : array( 'blog_id' => get_current_blog_id() ) );

		if ( 'delete' === $action ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			$wpdb->delete( shawesome_sh_reports_table(), $where );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
			$wpdb->update( shawesome_sh_reports_table(), array( 'status' => $status[ $action ] ), $where );
		}
	}

	wp_safe_redirect( add_query_arg( 'updated', 'reports', remove_query_arg( array( 'action', 'action2', 'report', '_wpnonce', '_wp_http_referer' ) ) ) );
	exit;
}

/**
 * Show a notice about new violations on the dashboard and on the plugins
 * screen, to users who manage the site (or, in the network admin, the
 * network). It goes away when the reports are opened or the notice is
 * dismissed.
 */
function shawesome_sh_new_reports_notice() {
	$screen  = get_current_screen();
	$network = is_network_admin();

	if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins', 'dashboard-network', 'plugins-network' ), true ) || ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) ) {
		return;
	}

	$since = (int) ( $network ? get_site_option( 'shawesome_sh_reports_seen', 0 ) : get_option( 'shawesome_sh_reports_seen', 0 ) );
	$count = count( shawesome_sh_new_reports( $network ? 0 : get_current_blog_id(), $since ) );

	if ( ! $count ) {
		return;
	}

	$args = array( 'tab' => 'reports' );
	$url  = $network ? shawesome_sh_network_page_url( $args ) : shawesome_sh_page_url( $args );
	$hide = wp_nonce_url( admin_url( 'admin-post.php?action=shawesome_sh_hide_notice' . ( $network ? '&network=1' : '' ) ), 'shawesome_sh_hide_notice' );
	?>
	<div class="notice notice-warning">
		<p>
			<strong>shawesome Security Headers:</strong>
			<?php
			/* translators: %s: number of new violations, "50+" for 50 or more */
			echo esc_html( sprintf( _n( '%s new Content Security Policy violation.', '%s new Content Security Policy violations.', $count, 'shawesome-security-headers' ), $count >= 50 ? '50+' : number_format_i18n( $count ) ) );
			?>
			<a href="<?php echo esc_url( $url ); ?>"><?php esc_html_e( 'View reports', 'shawesome-security-headers' ); ?></a>
			| <a href="<?php echo esc_url( $hide ); ?>"><?php esc_html_e( 'Dismiss', 'shawesome-security-headers' ); ?></a>
		</p>
	</div>
	<?php
}
add_action( 'admin_notices', 'shawesome_sh_new_reports_notice' );
add_action( 'network_admin_notices', 'shawesome_sh_new_reports_notice' );

/**
 * Dismiss the notice about new violations (admin-post.php?action=shawesome_sh_hide_notice).
 */
function shawesome_sh_hide_notice() {
	$network = isset( $_GET['network'] ) && is_multisite();

	if ( ! current_user_can( $network ? 'manage_network_options' : 'manage_options' ) ) {
		wp_die( esc_html__( 'Sorry, you are not allowed to manage options for this site.', 'shawesome-security-headers' ), '', array( 'response' => 403 ) );
	}
	check_admin_referer( 'shawesome_sh_hide_notice' );

	if ( $network ) {
		update_site_option( 'shawesome_sh_reports_seen', time() );
	} else {
		update_option( 'shawesome_sh_reports_seen', time(), false );
	}

	wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
	exit;
}
add_action( 'admin_post_shawesome_sh_hide_notice', 'shawesome_sh_hide_notice' );

/**
 * Suggest a text for the privacy policy about the reports.
 */
function shawesome_sh_privacy_policy() {
	wp_add_privacy_policy_content(
		'shawesome Security Headers',
		wp_kses_post(
			wpautop(
				sprintf(
					/* translators: %d: number of days */
					__( 'When a Content Security Policy is active, the browsers of visitors send reports about content the policy blocks, or would block, to this site. For each report, the site stores the directive, the origin of the blocked content (for example https://example.com), up to ten addresses of its own pages the report came from (without query strings) and when it occurred, summarized with a counter, for %d days after it last occurred. No IP addresses or other data that identify visitors are stored by this function. The web server may log the request like any other request.', 'shawesome-security-headers' ),
					shawesome_sh_get_preferences()['report_days']
				)
			)
		)
	);
}
add_action( 'admin_init', 'shawesome_sh_privacy_policy' );


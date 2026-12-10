<?php
/**
 * The table of sites in the network admin.
 *
 * @package Shawesome_Security_Headers
 */

// Prevent direct access.
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once ABSPATH . 'wp-admin/includes/class-wp-list-table.php';

/**
 * The table of sites in the network admin, with the result of the last check
 * of each site.
 */
class Shawesome_SH_Sites_Table extends WP_List_Table {

	/**
	 * Set up the table.
	 */
	public function __construct() {
		parent::__construct(
			array(
				'singular' => 'site',
				'plural'   => 'sites',
			)
		);
	}

	/**
	 * Columns of the table.
	 *
	 * @return array<string, string>
	 */
	public function get_columns() {
		return array(
			'cb'       => '<input type="checkbox">',
			'site'     => __( 'Site', 'shawesome-security-headers' ),
			'headers'  => __( 'Headers', 'shawesome-security-headers' ),
			'external' => __( 'Set externally', 'shawesome-security-headers' ),
			'warnings' => __( 'Warnings', 'shawesome-security-headers' ),
			'checked'  => __( 'Last check', 'shawesome-security-headers' ),
		);
	}

	/**
	 * Bulk actions.
	 *
	 * @return array<string, string>
	 */
	protected function get_bulk_actions() {
		return array( 'check' => __( 'Check selected', 'shawesome-security-headers' ) );
	}

	/**
	 * Load the sites of the current page, optionally filtered by the search.
	 */
	public function prepare_items() {
		$per_page = 20;
		$args     = array(
			'number'  => $per_page,
			'offset'  => ( $this->get_pagenum() - 1 ) * $per_page,
			'orderby' => 'id',
			'deleted' => 0,
		);
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$search = isset( $_REQUEST['s'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) : '';

		if ( '' !== $search ) {
			$args['search'] = '*' . $search . '*';
		}

		$total = get_sites(
			array_merge(
				$args,
				array(
					'count'  => true,
					'number' => 0,
					'offset' => 0,
				)
			)
		);

		$this->items           = array_map( 'shawesome_sh_site_row', get_sites( $args ) );
		$this->_column_headers = array( $this->get_columns(), array(), array(), 'site' );
		$this->set_pagination_args(
			array(
				'total_items' => (int) $total,
				'per_page'    => $per_page,
			)
		);
	}

	/**
	 * Checkbox of a row.
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_cb( $item ) {
		return sprintf(
			'<label class="screen-reader-text" for="shawesome-sh-site-%1$d">%2$s</label><input type="checkbox" name="sites[]" id="shawesome-sh-site-%1$d" value="%1$d">',
			$item['id'],
			/* translators: %s: site name */
			esc_html( sprintf( __( 'Select %s', 'shawesome-security-headers' ), $item['name'] ) )
		);
	}

	/**
	 * Name, address and links of a site.
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_site( $item ) {
		$actions = array(
			'manage' => sprintf( '<a href="%s">%s</a>', esc_url( $item['admin'] ), esc_html__( 'Manage headers', 'shawesome-security-headers' ) ),
			'visit'  => sprintf( '<a href="%s">%s</a>', esc_url( $item['url'] ), esc_html__( 'Visit', 'shawesome-security-headers' ) ),
		);

		return sprintf( '<strong><a href="%s">%s</a></strong><br>%s', esc_url( $item['admin'] ), esc_html( $item['name'] ), esc_html( $item['url'] ) ) . $this->row_actions( $actions );
	}

	/**
	 * A badge per header with its rating. The abbreviation is hidden from
	 * screen readers, which read the header name and its status instead.
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_headers( $item ) {
		$sources = array(
			'external' => __( 'set externally', 'shawesome-security-headers' ),
			'plugin'   => __( 'sent by the plugin', 'shawesome-security-headers' ),
			'dropped'  => __( 'sent by the plugin', 'shawesome-security-headers' ),
			'missing'  => __( 'not sent', 'shawesome-security-headers' ),
		);
		$badges  = '';

		foreach ( $item['results'] as $key => $result ) {
			$header  = shawesome_sh_headers()[ $key ];
			$rating  = shawesome_sh_rating( $key, $result );
			$label   = $header['header'] . ': ' . $sources[ $result['status'] ] . ', ' . $rating['text'];
			$badges .= sprintf(
				'<span class="shawesome-sh-status %s" title="%s"><span aria-hidden="true">%s</span><span class="screen-reader-text">%s</span></span> ',
				esc_attr( $rating['class'] ),
				esc_attr( $label ),
				esc_html( $header['abbr'] ),
				esc_html( $label )
			);
		}

		return '<div class="shawesome-sh-badges">' . $badges . '</div>';
	}

	/**
	 * Headers set externally on a site.
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_external( $item ) {
		$lines = array();

		foreach ( wp_list_filter( $item['results'], array( 'status' => 'external' ) ) as $key => $result ) {
			$lines[] = '<code>' . esc_html( shawesome_sh_headers()[ $key ]['header'] . ': ' . $result['value'] ) . '</code>';
		}

		return $lines ? implode( '<br>', $lines ) : '&mdash;';
	}

	/**
	 * Warnings of a site.
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_warnings( $item ) {
		$warnings = shawesome_sh_site_warnings( $item );

		return $warnings ? '<ul class="shawesome-sh-warnings"><li>' . implode( '</li><li>', array_map( 'esc_html', $warnings ) ) . '</li></ul>' : '&mdash;';
	}

	/**
	 * Time of the last check of a site, with a link that checks it now (the
	 * bulk action for this site).
	 *
	 * @param array<string, mixed> $item Row.
	 * @return string
	 */
	protected function column_checked( $item ) {
		$url = wp_nonce_url(
			shawesome_sh_network_page_url(
				array(
					'tab'     => 'sites',
					'action'  => 'check',
					'sites[]' => $item['id'],
				)
			),
			'bulk-sites'
		);

		return esc_html(
			empty( $item['probe']['time'] )
				? __( 'Not checked yet', 'shawesome-security-headers' )
				: wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $item['probe']['time'] )
		) . sprintf( '<br><a href="%s">%s</a>', esc_url( $url ), esc_html__( 'Check now', 'shawesome-security-headers' ) );
	}
}

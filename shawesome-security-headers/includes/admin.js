/**
 * Boxes with tabs: the server configuration on the Overview tab (with a copy
 * button for the shown server) and the output of the Content Security
 * Policy. PHP renders all panels, so without this script each is shown.
 */
document.querySelectorAll( '[data-tabs]' ).forEach( ( snippet ) => {
	const tabs = snippet.querySelectorAll( '[data-tab]' );

	function show( server ) {
		tabs.forEach( ( tab ) => {
			tab.setAttribute( 'aria-pressed', String( tab.dataset.tab === server ) );
		} );
		snippet.querySelectorAll( '[data-panel]' ).forEach( ( panel ) => {
			panel.hidden = panel.dataset.panel !== server;
		} );
	}

	tabs.forEach( ( tab ) => {
		tab.addEventListener( 'click', () => show( tab.dataset.tab ) );
	} );

	const copy = snippet.querySelector( '[data-copy]' );
	const status = snippet.querySelector( '.shawesome-sh-snippet__status' );
	let timer;

	// The status next to the button is the visible feedback and the live region.
	copy?.addEventListener( 'click', async () => {
		let ok = true;

		try {
			await navigator.clipboard.writeText( snippet.querySelector( '[data-panel]:not([hidden]) code' ).textContent );
		} catch {
			ok = false;
		}

		clearTimeout( timer );
		status.textContent = ok ? copy.dataset.copied : copy.dataset.failed;
		timer = setTimeout( () => {
			status.textContent = '';
		}, 2000 );
	} );

	show( tabs[ 0 ].dataset.tab );
} );

/**
 * Directives of the Content Security Policy: add sources as chips with Enter
 * or the Add button, remove them with the cross, without reloading the page.
 * The server checks every source when the form is saved; without this script
 * the buttons save the form.
 */
document.querySelectorAll( '.shawesome-sh-directive[data-directive]' ).forEach( ( row ) => {
	const input = row.querySelector( '.shawesome-sh-add input' );
	const chips = row.querySelector( '.shawesome-sh-chips' );

	function addSources() {
		input.value.split( /\s+/ ).filter( Boolean ).forEach( ( source ) => {
			const chip = document.createElement( 'span' );
			const code = document.createElement( 'code' );
			const field = document.createElement( 'input' );
			const remove = document.createElement( 'button' );
			const label = document.createElement( 'span' );

			chip.className = 'shawesome-sh-chip';
			code.textContent = source;
			field.type = 'hidden';
			field.name = row.dataset.field + '[' + row.dataset.directive + '][]';
			field.value = source;
			remove.type = 'button';
			remove.className = 'shawesome-sh-chip-remove';
			remove.textContent = '\u00d7';
			label.className = 'screen-reader-text';
			label.textContent = chips.dataset.removeLabel.replace( '%s', source );
			remove.append( label );
			chip.append( code, field, remove );
			chips.append( chip );
		} );

		input.value = '';
		input.focus();
		row.dispatchEvent( new Event( 'change', { bubbles: true } ) );
	}

	input.addEventListener( 'keydown', ( event ) => {
		if ( 'Enter' === event.key ) {
			event.preventDefault();
			addSources();
		}
	} );

	row.querySelector( '[data-add]' ).addEventListener( 'click', ( event ) => {
		event.preventDefault();
		addSources();
	} );

	chips.addEventListener( 'click', ( event ) => {
		const remove = event.target.closest( '.shawesome-sh-chip-remove' );

		if ( remove ) {
			event.preventDefault();
			remove.closest( '.shawesome-sh-chip' ).remove();
			input.focus();
			chips.dispatchEvent( new Event( 'change', { bubbles: true } ) );
		}
	} );
} );

/**
 * Suggestions of the network in the directives of a site: the button adds
 * the source with the next save and turns into Undo; Hide hides the
 * suggestion with the next save and turns into Show again. A status region announces both. Without
 * this script, both buttons save the form at once.
 */
( function () {
	const status = document.querySelector( '[data-suggest-status]' );

	if ( ! status ) {
		return;
	}

	const form = status.closest( 'form' );
	const say = ( key, source ) => {
		status.textContent = status.dataset[ key ].replace( '%s', source );
	};

	form.querySelectorAll( '[data-suggest]' ).forEach( ( button ) => {
		const state = button.querySelector( '[data-suggest-state]' );
		const icon = button.querySelector( '[data-suggest-icon]' );
		const suggested = state.textContent;
		let field = null;

		button.addEventListener( 'click', ( event ) => {
			event.preventDefault();

			if ( field ) {
				field.remove();
				field = null;
			} else {
				field = document.createElement( 'input' );
				field.type = 'hidden';
				field.name = 'accept_network[]';
				field.value = button.value;
				form.append( field );
			}

			button.classList.toggle( 'is-added', !! field );
			button.setAttribute( 'aria-label', field ? button.dataset.undoLabel : button.dataset.addLabel );
			state.textContent = field ? state.dataset.added : suggested;
			icon.textContent = field ? '\u2713' : '+';
			say( field ? 'added' : 'undone', button.dataset.source );
			form.dispatchEvent( new Event( 'change' ) );
		} );
	} );

	form.querySelectorAll( '[data-hide]' ).forEach( ( button ) => {
		const item = button.closest( '.shawesome-sh-suggested__item' );
		const suggest = item.querySelector( '[data-suggest]' );
		const text = button.querySelector( '[data-hide-text]' );
		const hideLabel = text.textContent;
		let field = null;

		// Hide is a toggle as well, so a hide by mistake can be undone before saving.
		button.addEventListener( 'click', ( event ) => {
			event.preventDefault();

			if ( field ) {
				field.remove();
				field = null;
			} else {
				if ( suggest.classList.contains( 'is-added' ) ) {
					suggest.click();
				}
				field = document.createElement( 'input' );
				field.type = 'hidden';
				field.name = 'hide_suggestion[]';
				field.value = button.value;
				form.append( field );
			}

			item.classList.toggle( 'is-hidden', !! field );
			suggest.disabled = !! field;
			text.textContent = field ? text.dataset.show : hideLabel;
			say( field ? 'hidden' : 'shown', button.dataset.source );
			form.dispatchEvent( new Event( 'change' ) );
		} );
	} );
}() );

/**
 * The form of the Content Security Policy:
 *
 * - Preview: the server builds the header from the unsaved form with the same
 *   code as when saving, and lists invalid sources.
 * - Apply on a suggestion adds its report to the form; the source is added
 *   with the next save. Without this script, Apply saves the form at once.
 * - Saving asks for confirmation and shows the header; leaving the page with
 *   unsaved changes asks the browser to warn.
 */
( function () {
	const form = document.getElementById( 'shawesome-sh-csp-form' );

	if ( ! form ) {
		return;
	}

	const preview = form.querySelector( '[data-preview]' );
	const invalid = form.querySelector( '[data-preview-invalid]' );
	const status = form.querySelector( '[data-preview-status]' );
	let invalidCount = 0;
	const dialog = form.querySelector( '.shawesome-sh-dialog' );
	const serialize = () => new URLSearchParams( new FormData( form ) ).toString();
	const saved = serialize();
	let timer;
	let leaving = false;

	function blocks( target, data ) {
		if ( ! data.blocks.length ) {
			const empty = document.createElement( 'p' );

			empty.className = 'shawesome-sh-output__empty';
			empty.textContent = data.empty;
			target.replaceChildren( empty );
			return;
		}

		target.replaceChildren(
			...data.blocks.map( ( block ) => {
				const wrap = document.createElement( 'div' );
				const label = document.createElement( 'div' );
				const pre = document.createElement( 'pre' );

				wrap.className = ( 'shawesome-sh-block ' + block.class ).trim();
				label.className = 'shawesome-sh-block__label';
				label.textContent = block.name;
				pre.textContent = block.text;
				wrap.append( label, pre );
				return wrap;
			} )
		);
	}

	function refresh() {
		const data = new FormData( form );

		data.append( 'action', 'shawesome_sh_csp_preview' );

		return fetch( window.ajaxurl, { method: 'POST', body: data, credentials: 'same-origin' } )
			.then( ( response ) => response.json() )
			.then( ( response ) => {
				if ( ! response.success ) {
					return;
				}

				blocks( preview, response.data );
				invalid.replaceChildren(
					...response.data.invalid.map( ( line ) => {
						const item = document.createElement( 'li' );

						item.textContent = line;
						return item;
					} )
				);
				invalid.hidden = ! response.data.invalid.length;

				// Announce a short status instead of the whole header, and only
				// when the number of invalid sources changes.
				if ( response.data.invalid.length !== invalidCount ) {
					invalidCount = response.data.invalid.length;
					status.textContent = status.dataset.updated + ' ' + status.dataset.invalid.replace( '%d', invalidCount );
				}
			} )
			.catch( () => {} );
	}

	function schedule() {
		clearTimeout( timer );
		timer = setTimeout( refresh, 300 );
	}

	form.addEventListener( 'input', schedule );
	form.addEventListener( 'change', schedule );

	document.querySelectorAll( '[data-apply]' ).forEach( ( button ) => {
		const label = button.textContent;
		const note = button.closest( '.shawesome-sh-suggestion' ).querySelector( '.shawesome-sh-applied' );
		let field = null;

		button.addEventListener( 'click', ( event ) => {
			event.preventDefault();

			if ( field ) {
				field.remove();
				field = null;
			} else {
				field = document.createElement( 'input' );
				field.type = 'hidden';
				field.name = 'accept[]';
				field.value = button.value;
				form.append( field );
			}

			button.textContent = field ? button.dataset.undoLabel : label;
			button.classList.toggle( 'button-primary', ! field );
			note.hidden = ! field;
			schedule();
		} );
	} );

	form.addEventListener( 'submit', ( event ) => {
		if ( leaving || serialize() === saved ) {
			leaving = true;
			return;
		}

		event.preventDefault();
		refresh().then( () => {
			dialog.querySelector( '[data-confirm-output]' ).replaceChildren( ...Array.from( preview.children, ( child ) => child.cloneNode( true ) ) );
			dialog.showModal();
		} );
	} );

	dialog.querySelector( '[data-cancel]' ).addEventListener( 'click', () => dialog.close() );

	dialog.querySelector( '[data-confirm]' ).addEventListener( 'click', () => {
		leaving = true;
		dialog.close();
		form.requestSubmit();
	} );

	window.addEventListener( 'beforeunload', ( event ) => {
		if ( ! leaving && serialize() !== saved ) {
			event.preventDefault();
		}
	} );
}() );

/**
 * The Headers tab: show the status, description and warning of the selected
 * value of each header. PHP renders all of them, so the texts stay translatable
 * and the page shows the saved values without this script. Rows of headers set
 * externally have no selection.
 */
( function () {
	const form = document.querySelector( '.shawesome-sh-form' );

	if ( ! form ) {
		return;
	}

	function update() {
		form.querySelectorAll( '.shawesome-sh-row' ).forEach( ( row ) => {
			const select = row.querySelector( 'select' );

			if ( ! select ) {
				return;
			}

			const value = select.value;

			row.querySelectorAll( '[data-value]' ).forEach( ( element ) => {
				element.hidden = element.dataset.value !== value;
			} );

			row.querySelectorAll( '[data-compare]' ).forEach( ( element ) => {
				const selected = element.dataset.compare === value;

				element.classList.toggle( 'is-selected', selected );
				element.querySelector( 'button' ).setAttribute( 'aria-pressed', String( selected ) );
			} );
		} );
	}

	form.addEventListener( 'change', update );

	form.addEventListener( 'click', ( event ) => {
		const compare = event.target.closest( '[data-compare]' );

		if ( compare ) {
			compare.closest( '.shawesome-sh-row' ).querySelector( 'select' ).value = compare.dataset.compare;
			update();
		}
	} );

	form.querySelector( '.shawesome-sh-reset' ).addEventListener( 'click', () => {
		form.querySelectorAll( '[data-recommended]' ).forEach( ( row ) => {
			row.querySelector( 'select' ).value = row.dataset.recommended;
		} );
		update();
	} );

	// Browsers may restore the selection of the last visit when reloading.
	update();

	// Saving asks for confirmation and lists the changed headers. The form
	// has a field named "submit", so it is sent with requestSubmit().
	const dialog = form.querySelector( '.shawesome-sh-dialog' );
	let confirmed = false;

	if ( ! dialog ) {
		return;
	}

	form.addEventListener( 'submit', ( event ) => {
		const list = dialog.querySelector( '[data-changes]' );

		if ( confirmed ) {
			return;
		}

		list.replaceChildren();
		form.querySelectorAll( '[data-static]' ).forEach( ( box ) => {
			if ( box.checked !== box.defaultChecked ) {
				const item = document.createElement( 'li' );
				const name = document.createElement( 'code' );

				name.textContent = box.closest( '.shawesome-sh-row' ).querySelector( 'label code' ).textContent;
				item.append( name, ': ' + box.dataset.label + ' \u2192 ' + ( box.checked ? '\u2713' : '\u2717' ) );
				list.append( item );
			}
		} );
		form.querySelectorAll( '.shawesome-sh-row select' ).forEach( ( select ) => {
			const saved = Array.from( select.options ).find( ( option ) => option.defaultSelected );
			const chosen = select.options[ select.selectedIndex ];

			if ( saved && chosen !== saved ) {
				const item = document.createElement( 'li' );
				const name = document.createElement( 'code' );

				name.textContent = select.closest( '.shawesome-sh-row' ).querySelector( 'label code' ).textContent;
				item.append( name, ': ' + saved.textContent + ' \u2192 ' + chosen.textContent );
				list.append( item );
			}
		} );

		if ( list.children.length ) {
			event.preventDefault();
			dialog.showModal();
		}
	} );

	dialog.querySelector( '[data-cancel]' ).addEventListener( 'click', () => dialog.close() );

	dialog.querySelector( '[data-confirm]' ).addEventListener( 'click', () => {
		confirmed = true;
		dialog.close();
		form.requestSubmit();
	} );
}() );

/**
 * Settings tab: the bar shows unsaved changes, Discard resets the form, and
 * leaving the page with unsaved changes asks first.
 */
document.querySelectorAll( '.shawesome-sh-settings' ).forEach( ( form ) => {
	const state = form.querySelector( '.shawesome-sh-bar__state' );
	const discard = form.querySelector( '.shawesome-sh-bar__discard' );
	const saved = state.textContent;
	let dirty = false;
	let submitting = false;

	// Changed against the values from the server, also after the browser
	// restored the fields of the last visit.
	function update() {
		dirty = [ ...form.querySelectorAll( 'input[type="checkbox"], option' ) ].some( ( field ) => ( field.checked ?? field.selected ) !== ( field.defaultChecked ?? field.defaultSelected ) );
		state.textContent = dirty ? form.dataset.dirty : saved;
		state.classList.toggle( 'is-dirty', dirty );
		discard.hidden = ! dirty;
	}

	form.addEventListener( 'change', update );
	form.addEventListener( 'submit', () => {
		submitting = true;
	} );
	discard.addEventListener( 'click', () => {
		form.reset();
		update();
	} );
	window.addEventListener( 'beforeunload', ( event ) => {
		if ( dirty && ! submitting ) {
			event.preventDefault();
		}
	} );
	window.addEventListener( 'pageshow', update );
} );

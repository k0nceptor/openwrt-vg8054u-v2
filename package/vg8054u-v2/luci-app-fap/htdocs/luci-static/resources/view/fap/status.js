// SPDX-License-Identifier: GPL-2.0-only
'use strict';
'require view';
'require fs';
'require poll';
'require dom';

/*
 * Status page for fap.ko (BCM63268 FAP packet accelerator).
 * The router only hands out /proc/fap/stats (about 1 KB, once a second) and, while the
 * flow table is open, /proc/fap/flows (every 3 s). All parsing and rate maths happen here.
 */

var MEM = [ 'DSPRAM', 'PSM', 'QSM', 'HP' ];

function parseStats(txt) {
	var s = {}, m;

	txt.split('\n').forEach(function(l) {
		if ((m = l.match(/^state (.*)$/)))
			s.state = m[1];
		else if ((m = l.match(/^keepalives (\d+) \(last (\d+) ms ago\)/)))
			s.ka = +m[2];
		else if ((m = l.match(/^flows active (\d+) dying (\d+) max (\d+)/)))
			s.flows = [ +m[1], +m[3], +m[2] ];
		else if ((m = l.match(/^flows added (\d+) rejected (\d+) .*full (\d+) deleted (\d+).*?(?: evicted (\d+))?$/)))
			s.life = [ +m[1], +m[2], +m[3], +m[4], +(m[5] || 0) ];
		else if ((m = l.match(/^dspram moves: promoted (\d+) demoted (\d+)/)))
			s.moves = [ +m[1], +m[2] ];
		else if ((m = l.match(/^forwarded down (\d+) bytes (\d+) packets up (\d+) bytes (\d+) packets/)))
			s.fwd = [ +m[1], +m[2], +m[3], +m[4] ];
		/* a second core repeats its lines with "fap1 " in front */
		else if ((m = l.match(/^(fap1 )?fap cpu load \(newest first\):(.*)$/)))
			s[m[1] ? 'load1' : 'load'] = m[2].trim().split(/\s+/).map(function(v) { return parseInt(v, 10) || 0; });
		else if ((m = l.match(/^(fap1 )?flow memory used: dspram (\d+)\/(\d+) psm (\d+)\/(\d+) qsm (\d+)\/(\d+) hp (\d+)\/(\d+)/))) {
			s.mem = s.mem || [ [ 0, 0 ], [ 0, 0 ], [ 0, 0 ], [ 0, 0 ] ];
			for (var i = 0; i < 4; i++) {
				s.mem[i][0] += +m[2 + i * 2];
				s.mem[i][1] += +m[3 + i * 2];
			}
		}
		else if ((m = l.match(/^cascade pause (\S+) \((\d+) link/)))
			s.pause = [ m[1], +m[2] ];
		else if ((m = l.match(/^to_linux (\d+) zero_copy (\d+) copied (\d+) dropped (\d+)/)))
			s.linux = [ +m[1], +m[2], +m[3], +m[4] ];
		else if ((m = l.match(/^wifi (on|off): flows (\d+) sent (\d+) dropped (\d+)/)))
			s.wifi = [ m[1], +m[2], +m[3], +m[4] ];
		else if ((m = l.match(/^from wifi: flows (\d+) added (\d+) sent (\d+) dropped (\d+)/)))
			s.wifiin = [ +m[1], +m[2], +m[3], +m[4] ];
	});

	return s;
}

/* idx proto src -> dst nat natip hits bytes idle state encap... pN l2 M [in out] */
var FLOW_RE = /^(\d+) (tcp|udp) (\S+) -> (\S+) (snat|dnat) (\S+) (\d+) (\d+) (\d+) (\S+) (.*?) ?p(\d+) l2 (\d+)(?: (\S+) (\S+))?$/;

function parseFlows(txt) {
	var out = [];

	txt.split('\n').forEach(function(l) {
		var m = l.match(FLOW_RE);

		if (m)
			out.push({
				/* keyed by tuple, not table index: a DSPRAM move changes the index */
				key: m[2] + ' ' + m[3] + ' ' + m[4], proto: m[2], src: m[3], dst: m[4],
				snat: m[5] == 'snat', nat: m[6], hits: +m[7], bytes: +m[8], idle: +m[9],
				mem: m[10], encap: m[11] == '-' ? '' : m[11], iif: m[14], oif: m[15]
			});
	});

	return out;
}

function bar(used, total, label) {
	var pct = total ? Math.min(100, Math.round(used * 100 / total)) : 0;

	/* the theme prints the title over the bar; the inner div is only the fill */
	return E('div', { 'class': 'cbi-progressbar', 'title': label },
		E('div', { 'style': 'width:%d%%'.format(pct) }));
}

function row(title, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '33%' }, title),
		E('td', { 'class': 'td left' }, value)
	]);
}

return view.extend({
	prev: null,         /* last stats sample: { t, fwd } for the rate */
	flowPrev: {},       /* flow key -> { t, bytes } */
	tick: 0,

	load: function() {
		return fs.read('/proc/fap/stats').catch(function() { return null; });
	},

	readFlows: function() {
		return fs.exec('/bin/cat', [ '/proc/fap/flows' ]).then(function(r) {
			return parseFlows(r.stdout || '');
		}).catch(function() { return []; });
	},

	renderStatus: function(s) {
		var now = Date.now(), rate = null, rows = [];

		if (s.fwd && this.prev && this.prev.fwd) {
			var dt = (now - this.prev.t) / 1000;

			if (dt > 0)
				rate = [ Math.round((s.fwd[0] - this.prev.fwd[0]) * 8 / dt), Math.round((s.fwd[2] - this.prev.fwd[2]) * 8 / dt) ];
		}
		this.prev = { t: now, fwd: s.fwd };

		rows.push(row(_('State'), E('strong', {}, (s.state || '?') +
			(s.ka != null ? ' (' + _('keepalive %d ms ago').format(s.ka) + ')' : ''))));

		[ [ s.load, s.load1 ? _('FAP0 CPU (download)') : _('FAP CPU') ], [ s.load1, _('FAP1 CPU (upload)') ] ].forEach(function(c) {
			if (c[0] && c[0].length)
				rows.push(row(c[1], bar(c[0][0], 100, '%d%% (%s)'.format(c[0][0],
					_('avg %d%%').format(Math.round(c[0].reduce(function(a, b) { return a + b; }, 0) / c[0].length))))));
		});

		if (rate)
			rows.push(row(_('Forwarding now'), '%1000.2mbit/s ↓  %1000.2mbit/s ↑'.format(Math.max(rate[0], 0), Math.max(rate[1], 0))));
		if (s.fwd)
			rows.push(row(_('Forwarded in hardware'), '%1024.2mB ↓  %1024.2mB ↑  (%d / %d %s)'.format(
				s.fwd[0], s.fwd[2], s.fwd[1], s.fwd[3], _('packets'))));

		if (s.flows)
			rows.push(row(_('Flows'), bar(s.flows[0], s.flows[1], '%d / %d'.format(s.flows[0], s.flows[1]))));
		if (s.life)
			rows.push(row(_('Flow history'), _('%d added, %d deleted, %d rejected, %d table full, %d idle ones evicted').format(
				s.life[0], s.life[3], s.life[1], s.life[2], s.life[4])));
		if (s.moves)
			rows.push(row(_('DSPRAM moves'), _('%d promoted, %d demoted').format(s.moves[0], s.moves[1])));

		(s.mem || []).forEach(function(m, i) {
			rows.push(row(_('Flow memory %s').format(MEM[i]), bar(m[0], m[1], '%1024.1mB / %1024.1mB'.format(m[0], m[1]))));
		});

		if (s.linux)
			rows.push(row(_('Handed to Linux'), _('%d frames (%d zero-copy, %d copied), %d dropped').format(
				s.linux[0], s.linux[1], s.linux[2], s.linux[3])));
		if (s.wifi)
			rows.push(row(_('Towards Wi-Fi'), s.wifi[0] == 'on'
				? _('%d flows, %d frames sent, %d dropped').format(s.wifi[1], s.wifi[2], s.wifi[3]) : _('off')));
		if (s.wifiin && s.wifi && s.wifi[0] == 'on')
			rows.push(row(_('From Wi-Fi'), _('%d flows now (%d so far), %d frames sent, %d dropped').format(
				s.wifiin[0], s.wifiin[1], s.wifiin[2], s.wifiin[3])));
		if (s.pause)
			rows.push(row(_('Switch cascade flow control'), s.pause[0] == 'on'
				? _('on (%d link)').format(s.pause[1]) : _('off')));

		return E('table', { 'class': 'table' }, rows);
	},

	renderFlows: function(flows) {
		var now = Date.now(), prev = this.flowPrev, next = {};

		flows.forEach(function(f) {
			var p = prev[f.key];

			f.rate = (p && now > p.t && f.bytes >= p.bytes) ? Math.round((f.bytes - p.bytes) * 8000 / (now - p.t)) : 0;
			next[f.key] = { t: now, bytes: f.bytes };
		});
		this.flowPrev = next;

		flows.sort(function(a, b) { return b.rate - a.rate || b.bytes - a.bytes; });

		var rows = [ E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Proto')),
			E('th', { 'class': 'th' }, _('Source')),
			E('th', { 'class': 'th' }, _('Destination')),
			E('th', { 'class': 'th' }, _('NAT')),
			E('th', { 'class': 'th' }, _('Path')),
			E('th', { 'class': 'th right' }, _('Rate')),
			E('th', { 'class': 'th right' }, _('Total')),
			E('th', { 'class': 'th right' }, _('Idle')),
			E('th', { 'class': 'th' }, _('Memory'))
		]) ];

		flows.slice(0, 100).forEach(function(f) {
			rows.push(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, f.proto.toUpperCase()),
				E('td', { 'class': 'td' }, f.src),
				E('td', { 'class': 'td' }, f.dst),
				E('td', { 'class': 'td' }, (f.snat ? 'SNAT ' : 'DNAT ') + f.nat),
				E('td', { 'class': 'td' }, f.iif ? f.iif + ' → ' + f.oif + (f.encap ? ' (' + f.encap.trim() + ')' : '') : f.encap),
				E('td', { 'class': 'td right' }, f.rate ? '%1000.1mbit/s'.format(f.rate) : '-'),
				E('td', { 'class': 'td right' }, '%1024.1mB'.format(f.bytes)),
				E('td', { 'class': 'td right' }, f.idle + ' s'),
				E('td', { 'class': 'td' }, f.mem.toUpperCase())
			]));
		});

		if (rows.length == 1)
			rows.push(E('tr', { 'class': 'tr placeholder' }, E('td', { 'class': 'td' }, E('em', {}, _('No offloaded flows')))));
		else if (flows.length > 100)
			rows.push(E('tr', { 'class': 'tr' }, E('td', { 'class': 'td' }, E('em', {}, _('… and %d more').format(flows.length - 100)))));

		return E('table', { 'class': 'table' }, rows);
	},

	render: function(txt) {
		var self = this,
		    status = E('div', {}),
		    flows = E('div', {}, E('em', {}, _('Open to list the offloaded flows.'))),
		    details = E('details', {}, [ E('summary', {}, _('Offloaded flows')), flows ]);

		if (txt == null)
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', {}, _('Packet Accelerator')),
				E('div', { 'class': 'cbi-section' }, E('p', {}, _('The FAP driver is not loaded. If it stopped after a crash, the boot crash guard keeps it off until /etc/fap.crashguard is removed.')))
			]);

		dom.content(status, this.renderStatus(parseStats(txt)));

		poll.add(function() {
			self.tick++;

			var jobs = [ fs.read('/proc/fap/stats').then(function(t) {
				dom.content(status, self.renderStatus(parseStats(t)));
			}).catch(function() {}) ];

			if (details.open && self.tick % 3 == 1)
				jobs.push(self.readFlows().then(function(f) { dom.content(flows, self.renderFlows(f)); }));

			return Promise.all(jobs);
		}, 1);

		details.addEventListener('toggle', function() {
			if (details.open)
				self.readFlows().then(function(f) { dom.content(flows, self.renderFlows(f)); });
		});

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Packet Accelerator')),
			E('div', { 'class': 'cbi-map-descr' }, _('Hardware NAT offload on the BCM63268 FAP. Enable or disable it with "Hardware flow offloading" under Network → Firewall.')),
			E('div', { 'class': 'cbi-section' }, status),
			E('div', { 'class': 'cbi-section' }, details)
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

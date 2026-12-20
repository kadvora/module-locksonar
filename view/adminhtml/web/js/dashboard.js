define(['jquery'], function ($) {
    'use strict';

    return function (config, element) {
        var $root = $(element);
        var $toast = $root.find('[data-role="ls-toast"]');
        var $toastTitle = $toast.find('[data-role="ls-toast-title"]');
        var $toastDetail = $toast.find('[data-role="ls-toast-detail"]');
        var $toastProgress = $toast.find('[data-role="ls-toast-progress"]');
        var $contentWrap = $root.find('[data-role="ls-dashboard-content"]');
        var $lastSnapshot = $root.find('[data-role="ls-last-snapshot"]');
        var hideTimer = null;
        var finishHideTimer = null;
        var remainingMs = 0;
        var timerStartedAt = 0;
        var activeDurationMs = 0;
        var currentSortKey = 'priority';
        var currentSortDir = 'desc';
        var currentSortLabel = 'Risk Priority';
        var currentFilter = 'all';
        var currentSearchQuery = '';

        function clearTimers() {
            if (hideTimer !== null) {
                window.clearTimeout(hideTimer);
                hideTimer = null;
            }
            if (finishHideTimer !== null) {
                window.clearTimeout(finishHideTimer);
                finishHideTimer = null;
            }
        }

        function dismissToast() {
            clearTimers();
            $toast.removeClass('is-visible');
            finishHideTimer = window.setTimeout(function () {
                $toast.attr('hidden', 'hidden').removeClass('ls-toast-pass ls-toast-warn ls-toast-fail ls-toast-info is-sticky');
            }, 220);
        }

        function startDismissTimer(durationMs) {
            if (durationMs <= 0) {
                return;
            }
            remainingMs = durationMs;
            timerStartedAt = Date.now();
            hideTimer = window.setTimeout(dismissToast, durationMs);
        }

        function showToast(title, detail, tone, durationMs) {
            clearTimers();
            var ms = typeof durationMs === 'number' ? durationMs : 6000;
            activeDurationMs = ms;

            $toast
                .removeClass('ls-toast-pass ls-toast-warn ls-toast-fail ls-toast-info is-visible is-sticky is-paused')
                .addClass('ls-toast-' + (tone || 'info'));

            if (ms <= 0) {
                $toast.addClass('is-sticky');
            }

            $toastTitle.text(title || '');
            if (detail) {
                $toastDetail.text(detail).removeAttr('hidden');
            } else {
                $toastDetail.text('').attr('hidden', 'hidden');
            }

            /* Restart CSS countdown progress bar cleanly */
            $toastProgress.css({ animation: 'none' });
            $toast.removeAttr('hidden');
            if ($toastProgress.length && $toastProgress[0]) {
                void $toastProgress[0].offsetWidth;
            }

            if (ms > 0) {
                $toastProgress.css({
                    animation: 'ls-toast-countdown ' + ms + 'ms linear forwards'
                });
            }

            window.requestAnimationFrame(function () {
                $toast.addClass('is-visible');
            });

            startDismissTimer(ms);
        }

        $toast.on('mouseenter', function () {
            if (activeDurationMs <= 0 || hideTimer === null) {
                return;
            }
            var elapsed = Date.now() - timerStartedAt;
            remainingMs = Math.max(400, remainingMs - elapsed);
            window.clearTimeout(hideTimer);
            hideTimer = null;
            $toast.addClass('is-paused');
        });

        $toast.on('mouseleave', function () {
            if (activeDurationMs <= 0 || !$toast.hasClass('is-paused')) {
                return;
            }
            $toast.removeClass('is-paused');
            startDismissTimer(remainingMs);
        });

        $root.on('click', '[data-role="ls-toast-close"]', function () {
            dismissToast();
        });

        function copyTextToClipboard(text) {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                return navigator.clipboard.writeText(text);
            }

            return new Promise(function (resolve, reject) {
                var textarea = document.createElement('textarea');
                textarea.value = text;
                textarea.setAttribute('readonly', 'readonly');
                textarea.style.position = 'fixed';
                textarea.style.opacity = '0';
                document.body.appendChild(textarea);
                textarea.select();

                try {
                    var ok = document.execCommand('copy');
                    document.body.removeChild(textarea);
                    if (ok) {
                        resolve();
                    } else {
                        reject(new Error('Clipboard copy command failed'));
                    }
                } catch (err) {
                    document.body.removeChild(textarea);
                    reject(err);
                }
            });
        }

        function formatScanSummaryDetail(response) {
            if (response.failed_attempt_at) {
                return response.retained_status ? 'Showing the previous assessment.' : 'No assessment available.';
            }
            var parts = [];
            if (response.coverage && response.coverage.status === 'partial') {
                parts.push('Partial coverage');
            }
            var active = typeof response.active_exposures === 'number' ? response.active_exposures : null;
            var mitigated = typeof response.mitigated_count === 'number' ? response.mitigated_count : null;
            if (active !== null) {
                parts.push(active + ' active exposure' + (active === 1 ? '' : 's'));
            }
            if (mitigated !== null && mitigated > 0) {
                parts.push(mitigated + ' mitigated');
            }
            if (typeof response.posture_pass === 'number' && response.posture_total > 0) {
                parts.push(response.posture_pass + '/' + response.posture_total + ' PCI-DSS passed');
            }
            if (response.signature_valid === true) {
                parts.push('Ed25519 verified');
            }
            return parts.join(' · ');
        }

        function setScanButtonState($button, isBusy, labelText) {
            var $label = $button.find('[data-role="ls-btn-label"]');
            $button.attr('aria-disabled', String(isBusy)).toggleClass('is-loading', isBusy);
            if ($label.length) {
                $label.text(labelText);
            } else {
                $button.text(labelText);
            }
        }

        // The user may have moved on while the request was in flight.
        function restoreControlFocus(previous) {
            var row = previous.closest('[data-advisory-id]');
            var current = $contentWrap.find('button, input, summary, a').get().find(function (node) {
                if (node.tagName !== previous.tagName || node.closest('[hidden]')) {
                    return false;
                }
                var candidate = node.closest('[data-advisory-id]');
                if (row && (!candidate || candidate.dataset.advisoryId !== row.dataset.advisoryId)) {
                    return false;
                }
                return node.dataset.role === previous.dataset.role &&
                    node.dataset.filter === previous.dataset.filter &&
                    node.dataset.sortKey === previous.dataset.sortKey &&
                    node.href === previous.href;
            });
            if (current) {
                current.focus();
                if (current.dataset.role === 'ls-search') {
                    current.setSelectionRange(previous.selectionStart, previous.selectionEnd);
                }
            } else {
                $contentWrap.find('[data-role="ls-run-scan"]').trigger('focus');
            }
        }

        function collectOpenDetailIds() {
            var openIds = {};
            $root.find('[data-role="ls-finding-row"]').each(function () {
                var $row = $(this);
                var advisoryId = $row.attr('data-advisory-id');
                if (advisoryId && $row.find('details[open]').length > 0) {
                    openIds[advisoryId] = true;
                }
            });
            return openIds;
        }

        function restoreOpenDetails(openIds) {
            if (!openIds) {
                return;
            }
            $root.find('[data-role="ls-finding-row"]').each(function () {
                var $row = $(this);
                var advisoryId = $row.attr('data-advisory-id');
                if (advisoryId && openIds[advisoryId]) {
                    $row.find('details').attr('open', 'open');
                }
            });
        }

        function compareRows(rowA, rowB, sortKey, sortDir) {
            var $a = $(rowA);
            var $b = $(rowB);
            var mult = sortDir === 'asc' ? 1 : -1;
            var diff = 0;

            if (sortKey === 'priority') {
                var rankA = parseInt($a.attr('data-priority-rank'), 10) || 9999;
                var rankB = parseInt($b.attr('data-priority-rank'), 10) || 9999;
                diff = sortDir === 'desc' ? (rankA - rankB) : (rankB - rankA);
            } else if (sortKey === 'seq') {
                var seqA = parseInt($a.attr('data-seq-order'), 10) || 9999;
                var seqB = parseInt($b.attr('data-seq-order'), 10) || 9999;
                if (seqA === 9999 && seqB !== 9999) {
                    return 1;
                }
                if (seqB === 9999 && seqA !== 9999) {
                    return -1;
                }
                diff = (seqA - seqB) * mult;
            } else if (sortKey === 'status') {
                var stA = parseInt($a.attr('data-status-rank'), 10) || 99;
                var stB = parseInt($b.attr('data-status-rank'), 10) || 99;
                diff = (stA - stB) * mult;
            } else if (sortKey === 'exposure') {
                var expA = parseInt($a.attr('data-exposure-days'), 10);
                var expB = parseInt($b.attr('data-exposure-days'), 10);
                if (isNaN(expA)) {
                    expA = -1;
                }
                if (isNaN(expB)) {
                    expB = -1;
                }
                if (expA < 0 && expB >= 0) {
                    return 1;
                }
                if (expB < 0 && expA >= 0) {
                    return -1;
                }
                diff = (expA - expB) * mult;
            }

            if (diff !== 0) {
                return diff;
            }

            var tieA = parseInt($a.attr('data-priority-rank'), 10) || 9999;
            var tieB = parseInt($b.attr('data-priority-rank'), 10) || 9999;
            return tieA - tieB;
        }

        function updateSortLabel(label, sortKey, sortDir) {
            var $sortLabel = $root.find('[data-role="ls-sort-label"]');
            if (!$sortLabel.length) {
                return;
            }
            var suffix = sortDir === 'asc' ? 'Ascending' : 'Descending';
            if (sortKey === 'priority') {
                suffix = sortDir === 'desc' ? 'Highest first' : 'Lowest first';
            } else if (sortKey === 'seq') {
                suffix = sortDir === 'asc' ? 'Apply order #1 first' : 'Reverse order';
            } else if (sortKey === 'status') {
                suffix = sortDir === 'asc' ? 'Active first' : 'Mitigated first';
            }
            $sortLabel.text(label + ' (' + suffix + ')');
        }

        function applySort(sortKey, sortDir, label) {
            var $tbody = $root.find('[data-role="ls-findings-tbody"]');
            if (!$tbody.length) {
                return;
            }

            var rows = $tbody.children('[data-role="ls-finding-row"]').get();
            rows.sort(function (a, b) {
                return compareRows(a, b, sortKey, sortDir);
            });
            $.each(rows, function (_, row) {
                $tbody.append(row);
            });
            var $noMatchesRow = $tbody.children('[data-role="ls-no-matches"]');
            if ($noMatchesRow.length) {
                $tbody.append($noMatchesRow);
            }

            var $sortButtons = $root.find('[data-role="ls-sort"]');
            $sortButtons.each(function () {
                var $other = $(this);
                var isTarget = ($other.attr('data-sort-key') || '') === sortKey;
                $other.removeClass('is-sorted is-asc is-desc');
                if (isTarget) {
                    $other.addClass('is-sorted ' + (sortDir === 'asc' ? 'is-asc' : 'is-desc'));
                    $other.closest('th').attr('aria-sort', sortDir === 'asc' ? 'ascending' : 'descending');
                } else {
                    $other.closest('th').attr('aria-sort', 'none');
                }
            });

            updateSortLabel(label, sortKey, sortDir);
        }

        function updateSearchClearButton() {
            var $clearBtn = $root.find('[data-role="ls-search-clear"]');
            if (!$clearBtn.length) {
                return;
            }
            if (currentSearchQuery !== '') {
                $clearBtn.removeAttr('hidden');
            } else {
                $clearBtn.attr('hidden', 'hidden');
            }
        }

        function applyFilters() {
            var $tbody = $root.find('[data-role="ls-findings-tbody"]');
            if (!$tbody.length) {
                return;
            }

            var filter = currentFilter || 'all';
            var query = $.trim(currentSearchQuery).toLowerCase();
            var $filterButtons = $root.find('[data-role="ls-filter"]');
            var $countPill = $root.find('[data-role="ls-findings-count"]');
            var total = parseInt($countPill.attr('data-total'), 10) || 0;
            var visible = 0;

            $filterButtons.each(function () {
                var $other = $(this);
                var active = ($other.attr('data-filter') || 'all') === filter;
                $other.toggleClass('is-active', active).attr('aria-pressed', active ? 'true' : 'false');
            });

            updateSearchClearButton();

            $tbody.children('[data-role="ls-finding-row"]').each(function () {
                var $row = $(this);
                var matchesFilter = true;
                if (filter === 'active') {
                    matchesFilter = $row.attr('data-filter-active') === '1';
                } else if (filter === 'critical') {
                    matchesFilter = $row.attr('data-filter-critical') === '1';
                } else if (filter === 'core') {
                    matchesFilter = $row.attr('data-category') === 'core';
                } else if (filter === 'third_party') {
                    matchesFilter = $row.attr('data-category') === 'third_party';
                } else if (filter === 'mitigated') {
                    matchesFilter = $row.attr('data-filter-mitigated') === '1';
                }

                var matchesSearch = true;
                if (query !== '') {
                    var haystack = ($row.attr('data-search') || '').toLowerCase();
                    matchesSearch = haystack.indexOf(query) !== -1;
                }

                if (matchesFilter && matchesSearch) {
                    $row.removeAttr('hidden');
                    visible++;
                } else {
                    $row.attr('hidden', 'hidden');
                }
            });

            var $noMatchesRow = $tbody.children('[data-role="ls-no-matches"]');
            if ($noMatchesRow.length) {
                if (visible === 0) {
                    $noMatchesRow.removeAttr('hidden');
                } else {
                    $noMatchesRow.attr('hidden', 'hidden');
                }
            }

            if ($countPill.length) {
                var isFiltered = filter !== 'all' || query !== '';
                $countPill.text(
                    isFiltered
                        ? (visible + ' of ' + total + ' finding(s)')
                        : (total + ' finding(s)')
                );
            }
        }

        function pulseRefreshedCards() {
            var $cards = $root.find('.ls-kpi-card');
            $cards.addClass('ls-kpi-refreshed');
            window.setTimeout(function () {
                $cards.removeClass('ls-kpi-refreshed');
            }, 1050);
        }

        $root.on('click', '[data-role="ls-run-scan"]', function () {
            var $button = $(this);
            if ($button.attr('aria-disabled') === 'true') {
                return;
            }

            var $label = $button.find('[data-role="ls-btn-label"]');
            var originalLabel = $label.length ? $label.text() : $button.text();
            var $progress = $root.find('[data-role="ls-progress"]');

            if ($toast.hasClass('is-visible')) {
                dismissToast();
            }

            setScanButtonState($button, true, $progress.attr('data-label'));
            $progress.text($button.text());
            $contentWrap.addClass('is-scanning').attr('aria-busy', 'true');

            $.ajax({
                url: config.scanUrl,
                type: 'POST',
                dataType: 'json',
                data: {
                    form_key: window.FORM_KEY || ''
                }
            }).done(function (response) {
                $progress.text('');
                $contentWrap.removeClass('is-scanning').attr('aria-busy', 'false');

                if (response && response.success) {
                    if (typeof response.dashboard_html === 'string' && response.dashboard_html !== '') {
                        var parsedNodes = $.parseHTML(response.dashboard_html, document, false);
                        var openDetailIds = collectOpenDetailIds();
                        var comparisonOpen = $root.find('[data-role="ls-comparison"][open]').length > 0;
                        var active = document.activeElement;
                        var restoreFocus = $contentWrap[0].contains(active);
                        $contentWrap.empty();
                        if (parsedNodes && parsedNodes.length) {
                            $contentWrap.append(parsedNodes);
                        }
                        var $searchInput = $root.find('[data-role="ls-search"]');
                        if ($searchInput.length && currentSearchQuery !== '') {
                            $searchInput.val(currentSearchQuery);
                        }
                        if (currentSortKey !== 'priority' || currentSortDir !== 'desc') {
                            applySort(currentSortKey, currentSortDir, currentSortLabel);
                        }
                        if (currentFilter !== 'all' || $.trim(currentSearchQuery) !== '') {
                            applyFilters();
                        } else {
                            updateSearchClearButton();
                        }
                        restoreOpenDetails(openDetailIds);
                        if (comparisonOpen) {
                            $root.find('[data-role="ls-comparison"]').attr('open', 'open');
                        }
                        if (restoreFocus) {
                            restoreControlFocus(active);
                        }
                    } else {
                        setScanButtonState($button, false, originalLabel);
                    }

                    if (typeof response.last_snapshot_label === 'string' && response.last_snapshot_label !== '') {
                        $lastSnapshot.text(response.last_snapshot_label);
                    }

                    pulseRefreshedCards();

                    var summaryDetail = formatScanSummaryDetail(response);
                    var tone = response.overall_status === 'PROTECTED' ? 'pass' : 'warn';
                    showToast(
                        response.message || 'Security scan completed',
                        summaryDetail || 'Snapshot updated with the latest passive assessment.',
                        tone,
                        6500
                    );
                    return;
                }

                var errorMsg = (response && response.message)
                    ? response.message
                    : 'Scan could not complete. Please retry or check the system security log.';
                showToast('Scan failed', errorMsg, 'fail', 7000);
                setScanButtonState($button, false, originalLabel);
            }).fail(function (jqXHR) {
                $progress.text('');
                $contentWrap.removeClass('is-scanning').attr('aria-busy', 'false');
                var msg = 'The request could not be completed (HTTP ' + (jqXHR.status || 'network error') + ').';
                if (jqXHR.responseJSON && jqXHR.responseJSON.message) {
                    msg = jqXHR.responseJSON.message;
                }
                showToast('Scan failed', msg, 'fail', 7000);
                setScanButtonState($button, false, originalLabel);
            });
        });

        function handleCopyBrief(url, label, $button) {
            var originalLabel = $button.text();
            $button.prop('disabled', true).text('Preparing…');

            $.ajax({
                url: url,
                type: 'GET',
                dataType: 'text'
            }).done(function (content) {
                copyTextToClipboard(content).then(function () {
                    $button.addClass('is-copied').text('Copied');
                    showToast(
                        label + ' copied',
                        'Ready to paste into Jira, GitLab, GitHub, or security tickets.',
                        'pass',
                        4500
                    );
                    window.setTimeout(function () {
                        $button.removeClass('is-copied').prop('disabled', false).text(originalLabel);
                    }, 1800);
                }).catch(function () {
                    showToast(
                        'Clipboard blocked',
                        'Browser permissions blocked clipboard copy. Open the export endpoint directly.',
                        'fail',
                        6500
                    );
                    $button.prop('disabled', false).text(originalLabel);
                });
            }).fail(function (request) {
                showToast(
                    'Export unavailable',
                    request.status === 404
                        ? 'Run a security scan first to generate a fresh snapshot.'
                        : 'Unable to retrieve the report. Reload the page or check the LockSonar log.',
                    'fail',
                    6000
                );
                $button.prop('disabled', false).text(originalLabel);
            });
        }

        $root.on('click', '[data-role="ls-copy-brief-md"]', function () {
            handleCopyBrief(config.briefMarkdownUrl, 'Technical Brief (Markdown)', $(this));
        });

        $root.on('click', '[data-role="ls-copy-brief-json"]', function () {
            handleCopyBrief(config.briefJsonUrl, 'Technical Brief (JSON)', $(this));
        });

        $root.on('click', '[data-role="ls-sort"]', function () {
            var $btn = $(this);
            var key = $btn.attr('data-sort-key') || 'priority';
            var defaultDir = $btn.attr('data-default-dir') || 'desc';
            var label = $btn.attr('data-label') || key;

            if (currentSortKey === key) {
                currentSortDir = currentSortDir === 'asc' ? 'desc' : 'asc';
            } else {
                currentSortKey = key;
                currentSortDir = defaultDir;
            }
            currentSortLabel = label;

            applySort(currentSortKey, currentSortDir, currentSortLabel);
        });

        $root.on('click', '[data-role="ls-filter"]', function () {
            var $btn = $(this);
            currentFilter = $btn.attr('data-filter') || 'all';
            applyFilters();
        });

        $root.on('input', '[data-role="ls-search"]', function () {
            currentSearchQuery = String($(this).val() || '');
            applyFilters();
        });

        $root.on('keydown', '[data-role="ls-search"]', function (event) {
            if (event.key === 'Escape' && currentSearchQuery !== '') {
                event.preventDefault();
                currentSearchQuery = '';
                $(this).val('');
                applyFilters();
            }
        });

        $root.on('click', '[data-role="ls-search-clear"]', function () {
            currentSearchQuery = '';
            var $searchInput = $root.find('[data-role="ls-search"]');
            $searchInput.val('').trigger('focus');
            applyFilters();
        });

        $root.on('click', '[data-role="ls-reset-filters"]', function () {
            currentFilter = 'all';
            currentSearchQuery = '';
            $root.find('[data-role="ls-search"]').val('').trigger('focus');
            applyFilters();
        });
    };
});

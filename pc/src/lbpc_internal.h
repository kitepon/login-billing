// Between lbpc_win.cpp and lbpc_msstore.cpp. MIT.
#pragma once
#include <cstdint>
#include <string>

struct LbpcMs { int status; int entitlement; int64_t trial_ends_at; int trial_days_left; };

// Both run on their own worker thread (C++/WinRT must not block a UI thread) and never throw; status is a lb_pc_status_t.
LbpcMs lbpc_ms_check(void *hwnd);
LbpcMs lbpc_ms_purchase(void *hwnd, const std::string &product_id);

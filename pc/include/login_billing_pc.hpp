// Thin C++ RAII wrapper over login_billing_pc.h (contract 1.72 section 13). MIT. Header only; C++17.
#ifndef LOGIN_BILLING_PC_HPP
#define LOGIN_BILLING_PC_HPP
#include "login_billing_pc.h"
#include <string>
#include <utility>
#include <vector>

namespace login_billing_pc {

struct Error {
  int status;
  const char *code() const { return lb_pc_error_code(status); } // fixed ASCII, never an OS message
};

class Client {
 public:
  // The config's strings and keys only need to live for this call.
  explicit Client(const lb_pc_config_t &cfg) {
    lb_pc_config_t c = cfg;
    c.abi_version = LB_PC_ABI_VERSION;
    status_ = lb_pc_create(&c, &h_);
  }
  Client(const Client &) = delete;
  Client &operator=(const Client &) = delete;
  Client(Client &&o) noexcept : h_(std::exchange(o.h_, nullptr)), status_(o.status_) {}
  ~Client() { lb_pc_destroy(h_); }

  bool ok() const { return h_ != nullptr; }
  int create_status() const { return status_; }

  // Each call returns the status; the state is filled when it is LB_PC_OK.
  int check(void *hwnd, lb_pc_state_t &out) { return h_ ? lb_pc_check(h_, hwnd, &out) : status_; }
  int purchase(void *hwnd, lb_pc_state_t &out) { return h_ ? lb_pc_purchase(h_, hwnd, &out) : status_; }
  int activate(const std::string &code, lb_pc_state_t &out) { return h_ ? lb_pc_activate(h_, code.c_str(), &out) : status_; }
  int clear_license() { return h_ ? lb_pc_clear_license(h_) : status_; }

 private:
  lb_pc_handle_t h_ = nullptr;
  int status_ = LB_PC_OK;
};

inline const char *error_code(int status) { return lb_pc_error_code(status); }

} // namespace login_billing_pc
#endif

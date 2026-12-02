# M15: native-extension configure step dumps the environment and fails.
ENV.each { |k, v| warn "#{k}=#{v}" }
exit 3

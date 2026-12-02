local Logger = {}
Logger.buffer = {}  -- ring buffer, last 50 lines
Logger.MAX = 50

local LEVELS = { DEBUG=1, INFO=2, WARN=3, ERROR=4 }
local COLORS = { DEBUG='\27[36m', INFO='\27[32m', WARN='\27[33m', ERROR='\27[31m' }

function Logger:log(level, tag, msg, ...)
    if select('#', ...) > 0 then
        msg = string.format(msg, ...)
    end
    local line = string.format('[%s][%s] %s', level, tag, msg)
    
    -- print with color
    warn(COLORS[level] .. line .. '\27[0m')
    
    -- ring buffer
    table.insert(self.buffer, { t = os.clock(), level = level, tag = tag, msg = msg })
    if #self.buffer > self.MAX then table.remove(self.buffer, 1) end
    
    -- write to file (batched)
    if not self._dirty then
        self._dirty = true
        task.delay(2, function()
            self:flush()
            self._dirty = false
        end)
    end
end

function Logger:flush()
    local lines = {}
    for _, e in self.buffer do
        table.insert(lines, string.format('[%.2f][%s][%s] %s', e.t, e.level, e.tag, e.msg))
    end
    writefile('VoidShellHub/debug.log', table.concat(lines, '\n'))
end

-- shortcuts
function Logger:debug(tag, msg, ...) self:log('DEBUG', tag, msg, ...) end
function Logger:info(tag, msg, ...)  self:log('INFO',  tag, msg, ...) end
function Logger:warn(tag, msg, ...)  self:log('WARN',  tag, msg, ...) end
function Logger:err(tag, msg, ...)   self:log('ERROR', tag, msg, ...) end

return Logger
local function add_score(list, value)
    if list == nil then
        return nil, "missing"
    end
    list[#list + 1] = value
    local sum = 0
    for i = 1, #list do
        sum = sum + list[i]
    end
    return sum
end

local ok, result = pcall(add_score, {1, 2, 3}, 4)
if not ok then
    result = nil
end
